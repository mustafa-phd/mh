//! Zero-DOM Python-compatible JSON writer (`indent=2, sort_keys=True` + trailing `\n`)
//! and minimal JSON parser/pretty-printer for `/post`, `/put`, `/patch`, `/delete`, `/anything`.

/// Appends a JSON-escaped string (with surrounding `"..."`) directly to `out`.
/// Uses a fast-path slice copy for clean ASCII spans (zero per-byte branching on bulk payloads).
#[inline]
pub fn write_json_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b >= 0x20 && b != b'"' && b != b'\\' && b < 0x80 {
            i += 1;
            continue;
        }
        if i > start {
            out.extend_from_slice(&bytes[start..i]);
        }
        match b {
            b'"' => {
                out.extend_from_slice(b"\\\"");
                i += 1;
            }
            b'\\' => {
                out.extend_from_slice(b"\\\\");
                i += 1;
            }
            0x08 => {
                out.extend_from_slice(b"\\b");
                i += 1;
            }
            0x0c => {
                out.extend_from_slice(b"\\f");
                i += 1;
            }
            b'\n' => {
                out.extend_from_slice(b"\\n");
                i += 1;
            }
            b'\r' => {
                out.extend_from_slice(b"\\r");
                i += 1;
            }
            b'\t' => {
                out.extend_from_slice(b"\\t");
                i += 1;
            }
            0x00..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX[(b >> 4) as usize], HEX[(b & 0x0f) as usize]]);
                i += 1;
            }
            _ => {
                // Non-ASCII UTF-8: Python json.dumps default `ensure_ascii=True` escapes non-ASCII
                // as \uXXXX (or surrogate pair for > U+FFFF).
                let ch = s[i..].chars().next().unwrap_or('\u{FFFD}');
                let cp = ch as u32;
                if cp <= 0xFFFF {
                    write_u4_escape(out, cp as u16);
                } else {
                    let adj = cp - 0x10000;
                    let hi = 0xD800 + ((adj >> 10) as u16);
                    let lo = 0xDC00 + ((adj & 0x3FF) as u16);
                    write_u4_escape(out, hi);
                    write_u4_escape(out, lo);
                }
                i += ch.len_utf8();
            }
        }
        start = i;
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
    out.push(b'"');
}

#[inline]
fn write_u4_escape(out: &mut Vec<u8>, v: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.extend_from_slice(&[b'\\', b'u', HEX[((v >> 12) & 0xf) as usize], HEX[((v >> 8) & 0xf) as usize], HEX[((v >> 4) & 0xf) as usize], HEX[(v & 0xf) as usize]]);
}

/// Appends `2 * depth` ASCII space bytes to `out`.
#[inline]
pub fn write_indent(out: &mut Vec<u8>, depth: usize) {
    const SPACES: &[u8; 32] = b"                                ";
    let mut rem = depth * 2;
    while rem > 0 {
        let n = rem.min(SPACES.len());
        out.extend_from_slice(&SPACES[..n]);
        rem -= n;
    }
}

/// Writes a sorted map of `(key, values)` in Python `httpbin` format:
/// single value -> `"val"`, multiple values -> `["v1", "v2"]`, empty -> `{}`.
pub fn write_kv_map(out: &mut Vec<u8>, pairs: &[(String, Vec<String>)], depth: usize) {
    if pairs.is_empty() {
        out.extend_from_slice(b"{}");
        return;
    }
    out.extend_from_slice(b"{\n");
    for (idx, (k, vals)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b",\n");
        }
        write_indent(out, depth + 1);
        write_json_str(out, k);
        out.extend_from_slice(b": ");
        if vals.len() == 1 {
            write_json_str(out, &vals[0]);
        } else {
            out.extend_from_slice(b"[\n");
            for (vi, v) in vals.iter().enumerate() {
                if vi > 0 {
                    out.extend_from_slice(b",\n");
                }
                write_indent(out, depth + 2);
                write_json_str(out, v);
            }
            out.push(b'\n');
            write_indent(out, depth + 1);
            out.push(b']');
        }
    }
    out.push(b'\n');
    write_indent(out, depth);
    out.push(b'}');
}

/// Writes a sorted map of `(key, single_value)` directly to `out`.
pub fn write_str_map(out: &mut Vec<u8>, pairs: &[(String, String)], depth: usize) {
    if pairs.is_empty() {
        out.extend_from_slice(b"{}");
        return;
    }
    out.extend_from_slice(b"{\n");
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b",\n");
        }
        write_indent(out, depth + 1);
        write_json_str(out, k);
        out.extend_from_slice(b": ");
        write_json_str(out, v);
    }
    out.push(b'\n');
    write_indent(out, depth);
    out.push(b'}');
}

/// Minimal JSON AST used only when `/post`, `/put`, `/patch`, `/delete`, or `/anything`
/// receives a valid JSON body that must be emitted with sorted keys and 2-space indent.
#[derive(Debug)]
pub enum JsonVal<'a> {
    Null,
    Bool(bool),
    Num(&'a str),
    Str(JsonStr<'a>),
    Arr(Vec<JsonVal<'a>>),
    Obj(Vec<(JsonStr<'a>, JsonVal<'a>)>),
}

#[derive(Debug)]
pub enum JsonStr<'a> {
    Borrowed(&'a str),
    Owned(String),
}

impl JsonStr<'_> {
    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }
}

/// Parses a UTF-8 JSON document (with recursion limit 128). Returns `None` on any syntax error.
pub fn parse_json(input: &str) -> Option<JsonVal<'_>> {
    let mut p = JsonParser { bytes: input.as_bytes(), s: input, pos: 0 };
    p.skip_ws();
    let val = p.parse_val(0)?;
    p.skip_ws();
    if p.pos == p.bytes.len() {
        Some(val)
    } else {
        None
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    s: &'a str,
    pos: usize,
}

impl<'a> JsonParser<'a> {
    #[inline]
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self, depth: usize) -> Option<JsonVal<'a>> {
        if depth > 128 || self.pos >= self.bytes.len() {
            return None;
        }
        match self.bytes[self.pos] {
            b'n' => self.consume(b"null").then_some(JsonVal::Null),
            b't' => self.consume(b"true").then_some(JsonVal::Bool(true)),
            b'f' => self.consume(b"false").then_some(JsonVal::Bool(false)),
            b'"' => self.parse_str().map(JsonVal::Str),
            b'[' => self.parse_arr(depth + 1),
            b'{' => self.parse_obj(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_num(),
            _ => None,
        }
    }

    #[inline]
    fn consume(&mut self, lit: &[u8]) -> bool {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_str(&mut self) -> Option<JsonStr<'a>> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        let mut has_escape = false;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let end = self.pos;
                self.pos += 1;
                if !has_escape {
                    return Some(JsonStr::Borrowed(&self.s[start..end]));
                }
                return unescape_json_str(&self.s[start..end]).map(JsonStr::Owned);
            }
            if b == b'\\' {
                has_escape = true;
                self.pos += 2;
                if self.pos > self.bytes.len() {
                    return None;
                }
                continue;
            }
            if b < 0x20 {
                return None;
            }
            self.pos += 1;
        }
        None
    }

    fn parse_num(&mut self) -> Option<JsonVal<'a>> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos)? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                self.pos += 1;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let ds = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == ds {
                return None;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let es = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == es {
                return None;
            }
        }
        Some(JsonVal::Num(&self.s[start..self.pos]))
    }

    fn parse_arr(&mut self, depth: usize) -> Option<JsonVal<'a>> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Some(JsonVal::Arr(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_val(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Some(JsonVal::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Option<JsonVal<'a>> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Some(JsonVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return None;
            }
            self.pos += 1;
            self.skip_ws();
            let v = self.parse_val(depth)?;
            entries.push((k, v));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Some(JsonVal::Obj(entries));
                }
                _ => return None,
            }
        }
    }
}

fn hex_val(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some(u16::from(b - b'0')),
        b'a'..=b'f' => Some(u16::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u16::from(b - b'A' + 10)),
        _ => None,
    }
}

fn parse_u4(b: &[u8]) -> Option<u16> {
    if b.len() < 4 {
        return None;
    }
    Some((hex_val(b[0])? << 12) | (hex_val(b[1])? << 8) | (hex_val(b[2])? << 4) | hex_val(b[3])?)
}

fn unescape_json_str(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b != b'\\' {
            let ch = raw[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
        let esc = *bytes.get(i)?;
        i += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let u1 = parse_u4(bytes.get(i..i + 4)?)?;
                i += 4;
                if (0xD800..=0xDBFF).contains(&u1) {
                    if bytes.get(i..i + 2) != Some(b"\\u") {
                        return None;
                    }
                    i += 2;
                    let u2 = parse_u4(bytes.get(i..i + 4)?)?;
                    i += 4;
                    if !(0xDC00..=0xDFFF).contains(&u2) {
                        return None;
                    }
                    let cp = 0x10000 + ((u32::from(u1 - 0xD800) << 10) | u32::from(u2 - 0xDC00));
                    out.push(char::from_u32(cp)?);
                } else if (0xDC00..=0xDFFF).contains(&u1) {
                    return None;
                } else {
                    out.push(char::from_u32(u32::from(u1))?);
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Pretty-prints a parsed `JsonVal` in Python `json.dumps(val, indent=2, sort_keys=True)` format.
pub fn write_json_val(out: &mut Vec<u8>, val: &mut JsonVal<'_>, depth: usize) {
    match val {
        JsonVal::Null => out.extend_from_slice(b"null"),
        JsonVal::Bool(true) => out.extend_from_slice(b"true"),
        JsonVal::Bool(false) => out.extend_from_slice(b"false"),
        JsonVal::Num(n) => out.extend_from_slice(n.as_bytes()),
        JsonVal::Str(s) => write_json_str(out, s.as_str()),
        JsonVal::Arr(items) => {
            if items.is_empty() {
                out.extend_from_slice(b"[]");
                return;
            }
            out.extend_from_slice(b"[\n");
            for (idx, item) in items.iter_mut().enumerate() {
                if idx > 0 {
                    out.extend_from_slice(b",\n");
                }
                write_indent(out, depth + 1);
                write_json_val(out, item, depth + 1);
            }
            out.push(b'\n');
            write_indent(out, depth);
            out.push(b']');
        }
        JsonVal::Obj(entries) => {
            if entries.is_empty() {
                out.extend_from_slice(b"{}");
                return;
            }
            // Deduplicate keeping last value per key (Python dict semantics), then sort by key.
            // Fast check if already sorted and unique:
            let mut needs_dedup = false;
            for i in 1..entries.len() {
                if entries[i - 1].0.as_str() >= entries[i].0.as_str() {
                    needs_dedup = true;
                    break;
                }
            }
            if needs_dedup {
                // Stable sort by key, then keep last occurrence of duplicate keys.
                let mut indexed: Vec<(usize, JsonStr<'_>, JsonVal<'_>)> = entries.drain(..).enumerate().map(|(i, (k, v))| (i, k, v)).collect();
                indexed.sort_by(|a, b| a.1.as_str().cmp(b.1.as_str()).then_with(|| a.0.cmp(&b.0)));
                for (_, k, v) in indexed {
                    if let Some(last) = entries.last_mut()
                        && last.0.as_str() == k.as_str()
                    {
                        last.1 = v;
                        continue;
                    }
                    entries.push((k, v));
                }
            }
            out.extend_from_slice(b"{\n");
            for (idx, (k, v)) in entries.iter_mut().enumerate() {
                if idx > 0 {
                    out.extend_from_slice(b",\n");
                }
                write_indent(out, depth + 1);
                write_json_str(out, k.as_str());
                out.extend_from_slice(b": ");
                write_json_val(out, v, depth + 1);
            }
            out.push(b'\n');
            write_indent(out, depth);
            out.push(b'}');
        }
    }
}
