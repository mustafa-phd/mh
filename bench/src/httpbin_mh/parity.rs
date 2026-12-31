//! Exact `httpbin-py` parity helpers: redirect target safety, response-headers validation,
//! cookie attribute parsing, `Accept` negotiation, strict integer/seconds parsing, and status phrases.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const ENV_HEADERS: &[&str] = &[
    "x-varnish",
    "x-request-start",
    "x-heroku-queue-depth",
    "x-real-ip",
    "x-forwarded-proto",
    "x-forwarded-protocol",
    "x-forwarded-ssl",
    "x-heroku-queue-wait-time",
    "x-forwarded-for",
    "x-heroku-dynos-in-use",
    "x-forwarded-port",
    "x-request-id",
    "via",
    "total-route-time",
    "connect-time",
];

pub const ENV_COOKIES: &[&str] = &["_gauges_unique", "_gauges_unique_year", "_gauges_unique_month", "_gauges_unique_day", "_gauges_unique_hour", "__utmz", "__utma", "__utmb"];

pub const RESERVED_RESPONSE_HEADERS: &[&str] = &["content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection", "te", "trailer", "upgrade", "refresh", "x-content-type-options"];

const RENDERABLE_MEDIA_TYPES: &[&str] = &[
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "text/xml",
    "application/xml",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/x-ecmascript",
    "text/javascript",
    "text/ecmascript",
    "text/x-ecmascript",
    "text/x-javascript",
    "text/jscript",
    "text/livescript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
];

const INERT_MEDIA_TYPES: &[&str] = &["text/plain", "application/json", "application/octet-stream"];

const BLOCKED_HOST_SUFFIXES: &[&str] = &["localhost", "internal", "local", "localdomain", "nip.io", "sslip.io", "xip.io", "localtest.me", "lvh.me"];

const BLOCKED_HOST_NAMES: &[&str] = &["metadata", "instance-data"];

pub const STATUS_REFUSAL: &str = "invalid status: use a code from 200 to 599 that allows a body (not 204, 205 or 3xx)\n";

pub fn is_env_header(name_lower: &str) -> bool {
    ENV_HEADERS.contains(&name_lower)
}

pub fn is_env_cookie(name: &str) -> bool {
    ENV_COOKIES.contains(&name)
}

pub fn is_true_param(value: &str) -> bool {
    value == "1" || value.eq_ignore_ascii_case("true")
}

pub fn is_token_char(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z'
    )
}

/// Returns `true` if `name` is a non-empty RFC 9110 header field-name token (rejects CR/LF/NUL/spaces/colons).
pub fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_token_char)
}

/// Returns `true` if `value` contains CR, LF, NUL, or other forbidden header control bytes.
pub fn contains_header_ctl(value: &str) -> bool {
    value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

/// Returns `true` if `scheme` is a valid RFC 3986 URI scheme (`ALPHA *(ALPHA / DIGIT / "+" / "-" / ".")`).
pub fn is_valid_uri_scheme(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    !bytes.is_empty() && bytes[0].is_ascii_alphabetic() && bytes[1..].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Validates cookie names and `attr[...]` values against CRLF/control-character injection.
pub fn cookie_input_error(pairs: &[(String, String)]) -> Option<String> {
    for (k, v) in pairs {
        if let Some(attr) = cookie_attribute_name(k) {
            if matches!(attr.as_str(), "domain" | "path" | "samesite") && contains_header_ctl(v) {
                return Some(format!("invalid cookie attribute \"{k}\""));
            }
        } else if k.is_empty() || k.bytes().any(|b| b < 0x20 || b == 0x7f || b == b';' || b == b'=') {
            return Some(format!("invalid cookie name \"{k}\""));
        }
    }
    None
}

/// Validates a single cookie name (e.g. from `/cookies/set/<name>/<val>`) against CRLF/control injection.
pub fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty() && !name.bytes().any(|b| b < 0x20 || b == 0x7f || b == b';' || b == b'=')
}

pub fn caller_may_not_set(header: &str) -> bool {
    let lower = header.to_ascii_lowercase();
    RESERVED_RESPONSE_HEADERS.contains(&lower.as_str()) || lower.starts_with("proxy-")
}

pub fn is_renderable_media_type(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    RENDERABLE_MEDIA_TYPES.contains(&media_type.as_str()) || media_type.ends_with("+xml")
}

pub fn is_inert_media_type(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    INERT_MEDIA_TYPES.contains(&media_type.as_str())
}

pub fn is_media_type(value: &str) -> bool {
    let (media_type, rest) = match value.split_once(';') {
        Some((m, r)) => (m, Some(r)),
        None => (value, None),
    };
    let Some((kind, subtype)) = media_type.trim().split_once('/') else {
        return false;
    };
    if kind.is_empty() || subtype.is_empty() || !kind.bytes().all(is_token_char) || !subtype.bytes().all(is_token_char) {
        return false;
    }
    let Some(mut rest) = rest else {
        return true;
    };
    let mut seen: Vec<String> = Vec::new();
    loop {
        let trimmed = rest.trim_matches([' ', '\t']);
        if trimmed.is_empty() {
            return true;
        }
        // Parse `; name = value` where we already consumed the leading `;` on first iteration
        let bytes = trimmed.as_bytes();
        let mut i = 0;
        while i < bytes.len() && is_token_char(bytes[i]) {
            i += 1;
        }
        if i == 0 {
            return false;
        }
        let name = trimmed[..i].to_ascii_lowercase();
        if seen.iter().any(|s| s == &name) {
            return false;
        }
        seen.push(name);
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return false;
        }
        i += 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            return false;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return false;
            }
        } else {
            let start = i;
            while i < bytes.len() && is_token_char(bytes[i]) {
                i += 1;
            }
            if i == start {
                return false;
            }
        }
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i == bytes.len() {
            return true;
        }
        if bytes[i] != b';' {
            return false;
        }
        rest = &trimmed[i + 1..];
    }
}

pub fn content_type_refusal(values: &[String]) -> Option<&'static str> {
    if values.len() > 1 {
        return Some("only one Content-Type is allowed");
    }
    let value = values.first()?;
    if value.bytes().any(|b| (b < b' ' && b != b'\t') || b >= 0x7f) || !is_media_type(value) {
        return Some("the Content-Type is not a valid media type");
    }
    if is_renderable_media_type(value) {
        return Some("this Content-Type is not allowed");
    }
    None
}

pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn request_cookie_host(host: &str) -> String {
    let lower = host.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_owned()
    } else {
        lower.split(':').next().unwrap_or("").to_owned()
    }
}

pub fn set_cookie_error(value: &str, host: &str) -> Option<String> {
    if contains_header_ctl(value) {
        return Some(format!("invalid Set-Cookie \"{value}\""));
    }
    let (pair, attributes) = match value.split_once(';') {
        Some((p, a)) => (p, Some(a)),
        None => (value, None),
    };
    let Some((raw_name, raw_val)) = pair.split_once('=') else {
        return Some(format!("invalid Set-Cookie \"{value}\""));
    };
    let name = raw_name.trim();
    let mut cookie_value = raw_val.trim();
    if cookie_value.len() > 1 && cookie_value.starts_with('"') && cookie_value.ends_with('"') {
        cookie_value = &cookie_value[1..cookie_value.len() - 1];
    }
    if name.is_empty() || !name.bytes().all(is_token_char) || cookie_value.chars().any(|c| !(' '..='~').contains(&c) || c == '"' || c == '\\') {
        return Some(format!("invalid Set-Cookie \"{value}\""));
    }
    if let Some(attrs) = attributes {
        for attr in attrs.split(';') {
            let (attr_name, domain_val) = match attr.split_once('=') {
                Some((a, d)) => (a, d),
                None => (attr, ""),
            };
            let norm = attr_name.trim().replace('\u{0130}', "i").to_ascii_lowercase();
            if norm != "domain" {
                continue;
            }
            let domain = domain_val.trim();
            let bare = domain.to_ascii_lowercase();
            let bare = bare.strip_prefix('.').unwrap_or(&bare);
            if host.is_empty() || bare != host {
                return Some(format!("Set-Cookie Domain must be the request host \"{host}\", got \"{domain}\""));
            }
        }
    }
    None
}

pub fn cookie_attribute_name(key: &str) -> Option<String> {
    if key.starts_with("attr[") && key.ends_with(']') {
        Some(key[5..key.len() - 1].replace('\u{0130}', "i").to_ascii_lowercase())
    } else {
        None
    }
}

pub struct CookieAttrs {
    pub domain: Option<String>,
    pub path: Option<String>,
    pub secure: bool,
    pub httponly: bool,
    pub samesite: Option<&'static str>,
}

pub fn parse_cookie_attributes(pairs: &[(String, String)], default_secure: bool) -> CookieAttrs {
    let mut attrs = CookieAttrs { domain: None, path: Some("/".to_owned()), secure: default_secure, httponly: false, samesite: None };
    for (key, value) in pairs {
        if let Some(name) = cookie_attribute_name(key) {
            match name.as_str() {
                "domain" => attrs.domain = if value.is_empty() { None } else { Some(value.clone()) },
                "path" => attrs.path = if value.is_empty() { None } else { Some(value.clone()) },
                "httponly" => attrs.httponly = is_true_param(value),
                "secure" => attrs.secure = is_true_param(value),
                "samesite" => {
                    if value.eq_ignore_ascii_case("strict") {
                        attrs.samesite = Some("Strict");
                    } else if value.eq_ignore_ascii_case("lax") {
                        attrs.samesite = Some("Lax");
                    } else if value.eq_ignore_ascii_case("none") {
                        attrs.samesite = Some("None");
                    }
                }
                _ => {}
            }
        }
    }
    attrs
}

pub fn cookie_domain_error(pairs: &[(String, String)], host: &str) -> Option<String> {
    for (key, domain) in pairs {
        if cookie_attribute_name(key).as_deref() != Some("domain") {
            continue;
        }
        let bare = domain.to_ascii_lowercase();
        let bare = bare.strip_prefix('.').unwrap_or(&bare);
        if host.is_empty() || bare != host {
            return Some(format!("attr[Domain] must be the request host \"{host}\", got \"{domain}\""));
        }
    }
    None
}

fn is_cookie_no_quote_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '!' | '#' | '$' | '%' | '&' | '\'' | '(' | ')' | '*' | '+' | '-' | '.' | '/' | ':' | '<' | '=' | '>' | '?' | '@' | '[' | ']' | '^' | '`' | '{' | '|' | '}' | '~')
}

fn quote_cookie_value(value: &str) -> String {
    if value.chars().all(is_cookie_no_quote_char) {
        return value.to_owned();
    }
    let mut out = String::with_capacity(value.len() + 8);
    out.push('"');
    for b in value.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x00..=0x1f | b',' | b';' | 0x7f..=0xff => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\{b:03o}");
            }
            _ => out.push(b as char),
        }
    }
    out.push('"');
    out
}

pub fn format_set_cookie(key: &str, value: &str, attrs: &CookieAttrs, delete: bool) -> String {
    // Werkzeug tunnels UTF-8 cookie keys through latin-1 so the wire bytes are UTF-8.
    let key_latin1: String = key.bytes().map(|b| b as char).collect();
    let quoted_val = quote_cookie_value(value);
    let mut out = format!("{key_latin1}={quoted_val}");
    if let Some(ref d) = attrs.domain {
        out.push_str("; Domain=");
        out.push_str(d);
    }
    if delete {
        out.push_str("; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0");
    }
    if attrs.secure {
        out.push_str("; Secure");
    }
    if attrs.httponly {
        out.push_str("; HttpOnly");
    }
    if let Some(ref p) = attrs.path {
        out.push_str("; Path=");
        out.push_str(p);
    }
    if let Some(ss) = attrs.samesite {
        out.push_str("; SameSite=");
        out.push_str(ss);
    }
    out
}

pub fn servable_status(value: &str) -> Option<u16> {
    if value.is_empty() || value.len() > 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status: u16 = value.parse().ok()?;
    if status.to_string() != value {
        return None;
    }
    if !(200..=599).contains(&status) || status == 204 || status == 205 || (300..400).contains(&status) {
        return None;
    }
    Some(status)
}

pub fn parse_integer(text: &str) -> Result<i64, String> {
    let bytes = text.as_bytes();
    let start = usize::from(bytes.first().is_some_and(|&b| b == b'+' || b == b'-'));
    if start >= bytes.len() || !bytes[start..].iter().all(u8::is_ascii_digit) {
        return Err(format!("parsing {}: invalid syntax", json_quote(text)));
    }
    text.parse::<i64>().map_err(|_| format!("parsing {}: value out of range", json_quote(text)))
}

pub fn parse_seconds(text: &str) -> Result<f64, String> {
    let lower = text.to_ascii_lowercase();
    let stripped = lower.strip_prefix('+').or_else(|| lower.strip_prefix('-')).unwrap_or(&lower);
    if stripped == "inf" || stripped == "infinity" {
        return Ok(if lower.starts_with('-') { f64::NEG_INFINITY } else { f64::INFINITY });
    }
    if is_valid_decimal_seconds(text) {
        let clean = text.replace('_', "");
        let v: f64 = clean.parse().map_err(|_| format!("parsing {}: invalid syntax", json_quote(text)))?;
        if !v.is_finite() {
            return Err(format!("parsing {}: value out of range", json_quote(text)));
        }
        return Ok(v);
    }
    if let Some(v) = parse_hex_seconds(text) {
        if !v.is_finite() {
            return Err(format!("parsing {}: value out of range", json_quote(text)));
        }
        return Ok(v);
    }
    Err(format!("parsing {}: invalid syntax", json_quote(text)))
}

fn is_valid_decimal_seconds(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = usize::from(b.first().is_some_and(|&c| c == b'+' || c == b'-'));
    if i >= b.len() {
        return false;
    }
    let has_int = if b[i].is_ascii_digit() {
        i = consume_digits_with_underscores(b, i, false);
        true
    } else {
        false
    };
    let mut has_frac = false;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        if i < b.len() && b[i].is_ascii_digit() {
            i = consume_digits_with_underscores(b, i, false);
            has_frac = true;
        } else if !has_int {
            return false;
        }
    }
    if !has_int && !has_frac {
        return false;
    }
    if i < b.len() && matches!(b[i], b'e' | b'E') {
        i += 1;
        if i < b.len() && matches!(b[i], b'+' | b'-') {
            i += 1;
        }
        if i >= b.len() || !b[i].is_ascii_digit() {
            return false;
        }
        i = consume_digits_with_underscores(b, i, false);
    }
    i == b.len()
}

fn consume_digits_with_underscores(b: &[u8], mut i: usize, hex: bool) -> usize {
    let is_d = |c: u8| if hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() };
    while i < b.len() {
        if is_d(b[i]) {
            i += 1;
        } else if b[i] == b'_' && i + 1 < b.len() && is_d(b[i + 1]) {
            i += 2;
        } else {
            break;
        }
    }
    i
}

fn parse_hex_seconds(s: &str) -> Option<f64> {
    let b = s.as_bytes();
    let mut i = 0;
    let neg = if b.first() == Some(&b'-') {
        i = 1;
        true
    } else {
        if b.first() == Some(&b'+') {
            i = 1;
        }
        false
    };
    if i + 2 > b.len() || b[i] != b'0' || !matches!(b[i + 1], b'x' | b'X') {
        return None;
    }
    i += 2;
    let mut has_digit = false;
    let mut mantissa = 0.0f64;
    let mut frac_scale = 1.0f64;
    while i < b.len() {
        if b[i] == b'_' && i + 1 < b.len() && b[i + 1].is_ascii_hexdigit() {
            i += 1;
        }
        if b[i].is_ascii_hexdigit() {
            has_digit = true;
            mantissa = mantissa * 16.0 + f64::from(hex_val(b[i]));
            i += 1;
        } else {
            break;
        }
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        if i < b.len() && b[i].is_ascii_hexdigit() {
            while i < b.len() {
                if b[i] == b'_' && i + 1 < b.len() && b[i + 1].is_ascii_hexdigit() {
                    i += 1;
                }
                if b[i].is_ascii_hexdigit() {
                    has_digit = true;
                    frac_scale /= 16.0;
                    mantissa += f64::from(hex_val(b[i])) * frac_scale;
                    i += 1;
                } else {
                    break;
                }
            }
        }
    }
    if !has_digit || i >= b.len() || !matches!(b[i], b'p' | b'P') {
        return None;
    }
    i += 1;
    let exp_neg = if i < b.len() && b[i] == b'-' {
        i += 1;
        true
    } else {
        if i < b.len() && b[i] == b'+' {
            i += 1;
        }
        false
    };
    if i >= b.len() || !b[i].is_ascii_digit() {
        return None;
    }
    let exp_end = consume_digits_with_underscores(b, i, false);
    if exp_end != b.len() {
        return None;
    }
    let exp_str = s[i..exp_end].replace('_', "");
    let exp_u: i32 = exp_str.parse().unwrap_or(10_000);
    let exp = if exp_neg { -exp_u } else { exp_u };
    let val = if mantissa == 0.0 {
        0.0
    } else if exp > 1024 {
        f64::INFINITY
    } else if exp < -1075 {
        0.0
    } else {
        mantissa * 2.0f64.powi(exp)
    };
    Some(if neg { -val } else { val })
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

pub fn json_quote(s: &str) -> String {
    let mut buf = Vec::with_capacity(s.len() + 2);
    super::json::write_json_str(&mut buf, s);
    String::from_utf8(buf).unwrap_or_default()
}

pub fn whole_milliseconds(seconds: f64) -> f64 {
    ((seconds * 1000.0) as i64) as f64 / 1000.0
}

pub fn format_py_g(v: f64) -> String {
    // Matches Python "%g" for negative finite numbers like -1.0 -> "-1", -0.5 -> "-0.5"
    let s = format!("{v}");
    s
}

pub fn split_outside_quotes(text: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if ch == sep && !quoted {
            parts.push(&text[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    parts.push(&text[start..]);
    parts
}

fn accept_quality(params: &[&str]) -> f64 {
    for param in params {
        if let Some((name, value)) = param.split_once('=')
            && name.trim().eq_ignore_ascii_case("q")
        {
            return match value.trim().parse::<f64>() {
                Ok(q) if (0.0..=1.0).contains(&q) => q,
                _ => 0.0,
            };
        }
    }
    1.0
}

pub fn prefers_json(accept_values: &[&str]) -> bool {
    let (mut json_q, mut text_q) = (0.0f64, 0.0f64);
    let (mut json_pos, mut text_pos) = (-1i32, -1i32);
    let mut position = 0i32;
    for field in accept_values {
        for entry in split_outside_quotes(field, ',') {
            position += 1;
            let parts = split_outside_quotes(entry, ';');
            let q = accept_quality(&parts[1..]);
            let media_type = parts[0].trim().to_ascii_lowercase();
            if media_type == "application/json" && (q > json_q || json_pos < 0) {
                json_q = q;
                json_pos = position;
            } else if media_type == "text/plain" && (q > text_q || text_pos < 0) {
                text_q = q;
                text_pos = position;
            }
        }
    }
    json_q > 0.0 && (json_q > text_q || (json_q == text_q && json_pos < text_pos))
}

pub fn accepts_any_type(accept: &str) -> bool {
    for media_range in split_outside_quotes(accept, ',') {
        let parts = split_outside_quotes(media_range, ';');
        if parts[0].trim() != "*/*" {
            continue;
        }
        let mut quality = 1.0f64;
        for param in &parts[1..] {
            let (name, has_val, value) = match param.split_once('=') {
                Some((n, v)) => (n, true, v),
                None => (*param, false, ""),
            };
            if name.trim().eq_ignore_ascii_case("q") {
                quality = if !has_val {
                    0.0
                } else {
                    match value.trim().parse::<f64>() {
                        Ok(q) if q.is_finite() && q <= 1.0 => q,
                        _ => 0.0,
                    }
                };
            }
        }
        if quality > 0.0 {
            return true;
        }
    }
    false
}

/// Exact `httpbin.org` / Werkzeug `STATUS_PHRASES` for `/status/<code>?body=1`.
pub fn status_phrase(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Request Entity Too Large",
        414 => "Request URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Requested Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "Unknown Status",
    }
}

// ---------- Redirect Target Safety (mirrors httpbin/redirect_targets.py) ----------

fn split_scheme(target: &str) -> Option<(&str, &str)> {
    let bytes = target.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'+' | b'-' | b'.')) {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b':' {
        Some((&target[..i], &target[i + 1..]))
    } else {
        None
    }
}

fn has_bad_escape(target: &str) -> bool {
    let b = target.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

/// Splits netloc and path/query/fragment from `rest` starting with `//`.
fn split_netloc(rest_after_slashes: &str) -> (&str, &str) {
    for (i, b) in rest_after_slashes.bytes().enumerate() {
        if matches!(b, b'/' | b'?' | b'#') {
            return (&rest_after_slashes[..i], &rest_after_slashes[i..]);
        }
    }
    (rest_after_slashes, "")
}

fn extract_host_and_port(netloc: &str) -> &str {
    match netloc.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => netloc,
    }
}

fn parse_netloc_host_port(host_and_port: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = host_and_port.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if after.is_empty() {
            Some((host, None))
        } else if let Some(port) = after.strip_prefix(':') {
            Some((host, Some(port)))
        } else {
            None
        }
    } else if host_and_port.contains('[') || host_and_port.contains(']') {
        None
    } else if let Some((host, port)) = host_and_port.split_once(':') {
        if port.contains(':') {
            return None;
        }
        Some((host, Some(port)))
    } else {
        Some((host_and_port, None))
    }
}

pub fn unsafe_redirect_target(target: &str) -> Option<&'static str> {
    if target.chars().any(|c| c < ' ' || c == '\x7f' || c == '\\' || c == ' ') {
        return Some("redirect target contains a control character, space or backslash");
    }
    if has_bad_escape(target) {
        return Some("invalid redirect target");
    }
    let (scheme_raw, rest) = match split_scheme(target) {
        Some((s, r)) => (s, r),
        None => {
            if target.split('/').next().unwrap_or("").contains(':') {
                return Some("invalid redirect target");
            }
            ("", target)
        }
    };
    let netloc = if let Some(after_slashes) = rest.strip_prefix("//") {
        let (nl, _) = split_netloc(after_slashes);
        let hp = extract_host_and_port(nl);
        let Some((_, port_opt)) = parse_netloc_host_port(hp) else {
            return Some("invalid redirect target");
        };
        if let Some(port) = port_opt
            && !port.is_empty()
            && !port.bytes().all(|b| b.is_ascii_digit())
        {
            return Some("invalid redirect target");
        }
        nl
    } else {
        ""
    };

    let scheme = scheme_raw.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "" | "http" | "https") {
        return Some("only http and https redirect targets are allowed");
    }
    if !scheme.is_empty() && !rest.starts_with('/') {
        return Some("redirect target must use //host form");
    }
    let host_and_port = extract_host_and_port(netloc);
    if host_and_port.is_empty() && (!scheme.is_empty() || target.starts_with("//")) {
        return Some("redirect target has a scheme or // but no host");
    }
    if host_and_port.chars().any(|c| c > '~' || c == '%') {
        return Some("redirect target host must be plain ASCII (use punycode)");
    }
    let host_raw = if !host_and_port.is_empty() { parse_netloc_host_port(host_and_port).map(|(h, _)| h).unwrap_or("") } else { "" };
    let host_lower = host_raw.to_ascii_lowercase();
    let host = host_lower.strip_suffix('.').unwrap_or(&host_lower);
    if host.is_empty() {
        return None;
    }
    if internal_host_name(host) {
        return Some("redirect target is an internal host name");
    }
    if let Some(addr) = parse_host_address(host)
        && internal_address(addr)
    {
        return Some("redirect target is an internal address");
    }
    None
}

pub fn redirect_allowed(target: &str) -> bool {
    let (has_scheme, rest) = match split_scheme(target) {
        Some((_, r)) => (true, r),
        None => (false, target),
    };
    let path = if let Some(after) = rest.strip_prefix("//") { split_netloc(after).1 } else { rest };
    has_scheme || path.starts_with('/')
}

fn internal_host_name(host: &str) -> bool {
    if BLOCKED_HOST_NAMES.contains(&host) {
        return true;
    }
    BLOCKED_HOST_SUFFIXES.iter().any(|suffix| host == *suffix || (host.len() > suffix.len() && host.ends_with(suffix) && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'))
}

fn parse_host_address(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    parse_loose_ipv4(host).map(IpAddr::V4)
}

fn parse_loose_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut values: Vec<u32> = Vec::with_capacity(parts.len());
    for part in parts {
        let p = if part.eq_ignore_ascii_case("0x") { "0" } else { part };
        values.push(parse_c_number(p)?);
    }
    let last = values.len() - 1;
    let mut number = 0u32;
    for (i, &val) in values[..last].iter().enumerate() {
        if val > 0xFF {
            return None;
        }
        number |= val << (24 - 8 * i);
    }
    let max_last: u64 = 1u64 << (32 - 8 * last);
    if u64::from(values[last]) >= max_last {
        return None;
    }
    Some(Ipv4Addr::from(number | values[last]))
}

fn parse_c_number(text: &str) -> Option<u32> {
    if text.is_empty() || !underscores_ok(text) {
        return None;
    }
    let (digits, base): (&str, u32) = if let Some(rest) = text.strip_prefix('0') {
        if rest.len() >= 2 {
            match rest.as_bytes()[0].to_ascii_lowercase() {
                b'b' => (&rest[1..], 2),
                b'o' => (&rest[1..], 8),
                b'x' => (&rest[1..], 16),
                _ => (rest, 8),
            }
        } else {
            (rest, 8)
        }
    } else {
        (text, 10)
    };
    let clean = digits.replace('_', "");
    if clean.is_empty() {
        return Some(0);
    }
    u32::from_str_radix(&clean, base).ok()
}

fn underscores_ok(text: &str) -> bool {
    if !text.contains('_') {
        return true;
    }
    let b = text.as_bytes();
    let (mut i, mut saw, is_hex) = if b.len() >= 2 && b[0] == b'0' && matches!(b[1].to_ascii_lowercase(), b'b' | b'o' | b'x') { (2usize, b'0', b[1].eq_ignore_ascii_case(&b'x')) } else { (0usize, b'^', false) };
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() || (is_hex && c.is_ascii_hexdigit()) {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else if saw == b'_' {
            return false;
        } else {
            saw = b'!';
        }
        i += 1;
    }
    saw != b'_'
}

fn internal_address(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => is_internal_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_internal_v4(v4);
            }
            let segs = v6.segments();
            // 64:ff9b::/96 or ::/96 (embedded IPv4 in last 32 bits)
            if (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0)
                || (segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0 && (segs[6] != 0 || segs[7] > 1))
            {
                let v4 = Ipv4Addr::new((segs[6] >> 8) as u8, (segs[6] & 0xff) as u8, (segs[7] >> 8) as u8, (segs[7] & 0xff) as u8);
                return is_internal_v4(v4);
            }
            is_internal_v6(v6)
        }
    }
}

fn is_internal_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 127
        || o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
        || o[0] >= 224
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (18..=19).contains(&o[1]))
}

fn is_internal_v6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10
        || (s[0] & 0xff00) == 0xff00 // ff00::/8
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001) // 64:ff9b:1::/48
}

/// Percent-encodes non-ASCII UTF-8 bytes and control characters in a Location URI (matching Werkzeug's `iri_to_uri` for ASCII hosts).
pub fn encode_location_uri(target: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if target.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return target.to_owned();
    }
    let mut out = String::with_capacity(target.len() * 2);
    for b in target.bytes() {
        if (0x20..0x7f).contains(&b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0xf) as usize] as char);
        }
    }
    out
}

/// Decodes `%XX` sequences in a URL path or query matching Werkzeug's `uri_to_iri`.
pub fn uri_to_iri_part(input: &str, is_query: bool) -> String {
    let b = input.as_bytes();
    if !b.contains(&b'%') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            let first = (hex_val(b[i + 1]) << 4) | hex_val(b[i + 2]);
            if (0x21..=0x7e).contains(&first) {
                let keep_encoded = if is_query { matches!(first, b'#' | b'%' | b'&' | b'+' | b'=') } else { matches!(first, b'#' | b'%' | b'/' | b'?') };
                if !keep_encoded {
                    out.push(first as char);
                    i += 3;
                    continue;
                }
            } else if first >= 0x80 {
                let mut seq = Vec::with_capacity(4);
                let mut j = i;
                while j + 2 < b.len() && b[j] == b'%' && b[j + 1].is_ascii_hexdigit() && b[j + 2].is_ascii_hexdigit() {
                    let byte = (hex_val(b[j + 1]) << 4) | hex_val(b[j + 2]);
                    if byte < 0x80 {
                        break;
                    }
                    seq.push(byte);
                    j += 3;
                }
                if let Ok(s) = std::str::from_utf8(&seq) {
                    out.push_str(s);
                    i = j;
                    continue;
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}
