//! Zero-DOM Python-compatible JSON writer (`indent=2, sort_keys=True` + trailing `\n`)
//! and pooled flat-arena JSON parser/pretty-printer for `/post`, `/put`, `/patch`, `/delete`, `/anything`.

use std::cell::RefCell;

/// Lookup table: `0` = safe printable ASCII that needs no JSON escaping (`0x20..=0x7f` excluding `"` and `\`),
/// `1` = requires escaping (`< 0x20`, `"`, `\`, or non-ASCII `>= 0x80`).
const NEEDS_ESCAPE: [u8; 256] = {
    let mut t = [1u8; 256];
    let mut i = 0x20usize;
    while i < 0x80 {
        t[i] = 0;
        i += 1;
    }
    t[b'"' as usize] = 1;
    t[b'\\' as usize] = 1;
    t
};

/// Precomputed `,\n` followed by 32 ASCII spaces (covers indent depths 0..=16 in one slice copy).
const COMMA_NL_SPACES: &[u8; 34] = b",\n                                ";
/// Precomputed `\n` followed by 32 ASCII spaces (covers indent depths 0..=16 in one slice copy).
const NL_SPACES: &[u8; 33] = b"\n                                ";

#[inline]
fn swar_escape_mask(chunk: [u8; 8]) -> u64 {
    let w = u64::from_ne_bytes(chunk);
    // High-bit set => non-ASCII (>= 0x80)
    let non_ascii = w & 0x8080_8080_8080_8080;
    // For bytes < 0x80, (b - 0x20) has high bit set iff b < 0x20
    let ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & 0x8080_8080_8080_8080;
    // Byte == '"' (0x22)
    let q = w ^ 0x2222_2222_2222_2222;
    let has_quote = q.wrapping_sub(0x0101_0101_0101_0101) & !q & 0x8080_8080_8080_8080;
    // Byte == '\\' (0x5c)
    let bs = w ^ 0x5c5c_5c5c_5c5c_5c5c;
    let has_bs = bs.wrapping_sub(0x0101_0101_0101_0101) & !bs & 0x8080_8080_8080_8080;
    non_ascii | ctrl | has_quote | has_bs
}

#[inline]
fn first_mask_lane(mask: u64) -> usize {
    #[cfg(target_endian = "little")]
    {
        mask.trailing_zeros() as usize >> 3
    }
    #[cfg(target_endian = "big")]
    {
        mask.leading_zeros() as usize >> 3
    }
}

/// Returns the byte offset of the first byte in `bytes` that needs JSON escaping,
/// or `bytes.len()` if all bytes are safe printable ASCII.
/// Uses an 8-byte SWAR scan for bulk payloads with zero `unsafe`.
#[inline]
fn find_next_escape(bytes: &[u8]) -> usize {
    let mut i = 0usize;
    let len = bytes.len();
    while i + 8 <= len {
        let mask = swar_escape_mask([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]);
        if mask == 0 {
            i += 8;
            continue;
        }
        return i + first_mask_lane(mask);
    }
    while i < len {
        if NEEDS_ESCAPE[bytes[i] as usize] != 0 {
            return i;
        }
        i += 1;
    }
    len
}

#[inline]
fn stage_ascii_escape(stage: &mut [u8; 512], slen: &mut usize, b: u8) {
    match b {
        b'"' => {
            stage[*slen] = b'\\';
            stage[*slen + 1] = b'"';
            *slen += 2;
        }
        b'\\' => {
            stage[*slen] = b'\\';
            stage[*slen + 1] = b'\\';
            *slen += 2;
        }
        0x08 => {
            stage[*slen] = b'\\';
            stage[*slen + 1] = b'b';
            *slen += 2;
        }
        0x0c => {
            stage[*slen] = b'\\';
            stage[*slen + 1] = b'f';
            *slen += 2;
        }
        b'\n' => {
            stage[*slen] = b'\\';
            stage[*slen + 1] = b'n';
            *slen += 2;
        }
        b'\r' => {
            stage[*slen] = b'\\';
            stage[*slen + 1] = b'r';
            *slen += 2;
        }
        b'\t' => {
            stage[*slen] = b'\\';
            stage[*slen + 1] = b't';
            *slen += 2;
        }
        _ => {
            let [h0, h1] = crate::hex_pair_lower(0);
            let [h2, h3] = crate::hex_pair_lower(b);
            stage[*slen..*slen + 6].copy_from_slice(&[b'\\', b'u', h0, h1, h2, h3]);
            *slen += 6;
        }
    }
}

#[inline]
fn write_json_escaped_loop(out: &mut Vec<u8>, bytes: &[u8], mut on_non_ascii: impl FnMut(&mut Vec<u8>, usize) -> usize) {
    let len = bytes.len();
    out.reserve(len);
    // Fast path for mostly-clean or short strings: scan until the first escape.
    let first = find_next_escape(bytes);
    if first == len {
        out.extend_from_slice(bytes);
        return;
    }
    if first > 0 {
        out.extend_from_slice(&bytes[..first]);
    }
    // Stage dense escape sequences (e.g. JSON-inside-JSON `"data"` fields) into a stack buffer
    // to collapse thousands of tiny `Vec::extend_from_slice` calls into bulk copies.
    let mut stage = [0u8; 512];
    let mut slen = 0usize;
    let mut i = first;
    while i < len {
        // Consume safe 8-byte SWAR chunks directly when `stage` is small or flush on large runs.
        if i + 8 <= len {
            let chunk = [bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]];
            let mask = swar_escape_mask(chunk);
            if mask == 0 {
                if slen + 8 <= stage.len() {
                    stage[slen..slen + 8].copy_from_slice(&chunk);
                    slen += 8;
                    i += 8;
                    continue;
                }
                if slen > 0 {
                    out.extend_from_slice(&stage[..slen]);
                    slen = 0;
                }
                let run_start = i;
                i += 8;
                i += find_next_escape(&bytes[i..]);
                out.extend_from_slice(&bytes[run_start..i]);
                continue;
            }
            let lane = first_mask_lane(mask);
            if slen + lane + 6 > stage.len() {
                out.extend_from_slice(&stage[..slen]);
                slen = 0;
            }
            if lane > 0 {
                stage[slen..slen + lane].copy_from_slice(&chunk[..lane]);
                slen += lane;
                i += lane;
            }
            let b = bytes[i];
            if b < 0x80 {
                stage_ascii_escape(&mut stage, &mut slen, b);
                i += 1;
            } else {
                if slen > 0 {
                    out.extend_from_slice(&stage[..slen]);
                    slen = 0;
                }
                i += on_non_ascii(out, i);
            }
            continue;
        }
        let b = bytes[i];
        if NEEDS_ESCAPE[b as usize] == 0 {
            if slen == stage.len() {
                out.extend_from_slice(&stage[..slen]);
                slen = 0;
            }
            stage[slen] = b;
            slen += 1;
            i += 1;
        } else if b < 0x80 {
            if slen + 6 > stage.len() {
                out.extend_from_slice(&stage[..slen]);
                slen = 0;
            }
            stage_ascii_escape(&mut stage, &mut slen, b);
            i += 1;
        } else {
            if slen > 0 {
                out.extend_from_slice(&stage[..slen]);
                slen = 0;
            }
            i += on_non_ascii(out, i);
        }
    }
    if slen > 0 {
        out.extend_from_slice(&stage[..slen]);
    }
}

/// Appends JSON-escaped string contents (without surrounding quotes) directly to `out`.
/// Uses SWAR 8-byte scanning + bulk `extend_from_slice` for safe ASCII runs.
#[inline]
pub fn write_json_str_inner(out: &mut Vec<u8>, s: &str) {
    write_json_escaped_loop(out, s.as_bytes(), |out, i| {
        // Non-ASCII UTF-8: Python json.dumps default `ensure_ascii=True` escapes non-ASCII
        // as \uXXXX (or surrogate pair for > U+FFFF).
        let ch = s[i..].chars().next().unwrap_or('\u{FFFD}');
        let cp = ch as u32;
        if cp <= 0xFFFF {
            write_u4_escape(out, cp as u16);
        } else {
            let adj = cp - 0x10000;
            write_u4_escape(out, 0xD800 + ((adj >> 10) as u16));
            write_u4_escape(out, 0xDC00 + ((adj & 0x3FF) as u16));
        }
        ch.len_utf8()
    });
}

/// Appends a JSON-escaped string (with surrounding `"..."`) directly to `out`.
/// Uses SWAR 8-byte scanning + bulk `extend_from_slice` for safe ASCII runs.
#[inline]
pub fn write_json_str(out: &mut Vec<u8>, s: &str) {
    out.reserve(s.len() + 2);
    out.push(b'"');
    write_json_str_inner(out, s);
    out.push(b'"');
}

/// Appends JSON-escaped Latin-1 bytes (without surrounding quotes) directly to `out`,
/// matching `write_json_str` on `decode_latin1(bytes)` with zero heap allocations.
#[inline]
pub fn write_json_latin1_inner(out: &mut Vec<u8>, bytes: &[u8]) {
    write_json_escaped_loop(out, bytes, |out, i| {
        write_u4_escape(out, u16::from(bytes[i]));
        1
    });
}

/// Appends JSON-escaped Latin-1 bytes (with surrounding `"..."`) directly to `out`.
#[inline]
pub fn write_json_latin1_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.reserve(bytes.len() + 2);
    out.push(b'"');
    write_json_latin1_inner(out, bytes);
    out.push(b'"');
}

#[inline]
fn write_u4_escape(out: &mut Vec<u8>, v: u16) {
    let [h0, h1] = crate::hex_pair_lower((v >> 8) as u8);
    let [h2, h3] = crate::hex_pair_lower(v as u8);
    out.extend_from_slice(&[b'\\', b'u', h0, h1, h2, h3]);
}

/// Appends `2 * depth` ASCII space bytes to `out`.
#[inline]
fn write_indent(out: &mut Vec<u8>, depth: usize) {
    const SPACES: &[u8; 32] = b"                                ";
    let mut rem = depth * 2;
    while rem > 0 {
        let n = rem.min(SPACES.len());
        out.extend_from_slice(&SPACES[..n]);
        rem -= n;
    }
}

/// Appends `,\n` followed by `2 * depth` ASCII spaces in a single slice copy for common depths.
#[inline]
fn write_comma_nl_indent(out: &mut Vec<u8>, depth: usize) {
    let spaces = depth * 2;
    if spaces <= 32 {
        out.extend_from_slice(&COMMA_NL_SPACES[..2 + spaces]);
    } else {
        out.extend_from_slice(COMMA_NL_SPACES);
        write_indent(out, depth - 16);
    }
}

/// Appends `\n` followed by `2 * depth` ASCII spaces in a single slice copy for common depths.
#[inline]
pub(crate) fn write_nl_indent(out: &mut Vec<u8>, depth: usize) {
    let spaces = depth * 2;
    if spaces <= 32 {
        out.extend_from_slice(&NL_SPACES[..1 + spaces]);
    } else {
        out.extend_from_slice(NL_SPACES);
        write_indent(out, depth - 16);
    }
}

/// Writes a JSON separator for either pretty (`Some(depth)`) or compact (`None`) formatting.
#[inline]
pub(crate) fn write_entry_sep(out: &mut Vec<u8>, idx: usize, depth: Option<usize>) {
    match depth {
        Some(d) if idx > 0 => write_comma_nl_indent(out, d),
        Some(d) => write_nl_indent(out, d),
        None if idx > 0 => out.extend_from_slice(b", "),
        None => {}
    }
}

/// Writes a sorted map of `(key, values)` in Python `httpbin` format:
/// single value -> `"val"`, multiple values -> `["v1", "v2"]`, empty -> `{}`.
/// When `depth` is `Some(d)`, formats with 2-space indentation; when `None`, writes compact JSON.
pub fn write_kv_map_opt(out: &mut Vec<u8>, pairs: &[(String, Vec<String>)], depth: Option<usize>) {
    if pairs.is_empty() {
        out.extend_from_slice(b"{}");
        return;
    }
    let inner = depth.map(|d| d + 1);
    let arr_inner = depth.map(|d| d + 2);
    out.push(b'{');
    for (idx, (k, vals)) in pairs.iter().enumerate() {
        write_entry_sep(out, idx, inner);
        write_json_str(out, k);
        out.extend_from_slice(b": ");
        if vals.len() == 1 {
            write_json_str(out, &vals[0]);
        } else {
            out.push(b'[');
            for (vi, v) in vals.iter().enumerate() {
                write_entry_sep(out, vi, arr_inner);
                write_json_str(out, v);
            }
            if let Some(d) = inner {
                write_nl_indent(out, d);
            }
            out.push(b']');
        }
    }
    if let Some(d) = depth {
        write_nl_indent(out, d);
    }
    out.push(b'}');
}

/// Writes a sorted pretty-printed map of `(key, values)` at indentation `depth`.
pub fn write_kv_map(out: &mut Vec<u8>, pairs: &[(String, Vec<String>)], depth: usize) {
    write_kv_map_opt(out, pairs, Some(depth));
}

/// Writes a sorted map of `(key, single_value)` directly to `out`.
/// When `depth` is `Some(d)`, formats with 2-space indentation; when `None`, writes compact JSON.
pub fn write_str_map_opt(out: &mut Vec<u8>, pairs: &[(String, String)], depth: Option<usize>) {
    if pairs.is_empty() {
        out.extend_from_slice(b"{}");
        return;
    }
    let inner = depth.map(|d| d + 1);
    out.push(b'{');
    for (idx, (k, v)) in pairs.iter().enumerate() {
        write_entry_sep(out, idx, inner);
        write_json_str(out, k);
        out.extend_from_slice(b": ");
        write_json_str(out, v);
    }
    if let Some(d) = depth {
        write_nl_indent(out, d);
    }
    out.push(b'}');
}

/// Writes a sorted pretty-printed map of `(key, single_value)` at indentation `depth`.
pub fn write_str_map(out: &mut Vec<u8>, pairs: &[(String, String)], depth: usize) {
    write_str_map_opt(out, pairs, Some(depth));
}

/// Compact 8-byte `Copy` string reference into either the input JSON `&str` or `JsonArena::unescaped`.
/// Top 2 bits of `tag_len` encode kind:
/// - `0`: pure-ASCII unescaped slice of `input` (zero-rescan emit)
/// - `1`: unescaped UTF-8 slice of `input` containing non-ASCII bytes
/// - `2`: unescaped string stored in `arena.unescaped`
#[derive(Clone, Copy)]
struct StrRef {
    off: u32,
    tag_len: u32,
}

const STR_LEN_MASK: u32 = 0x3FFF_FFFF;
const STR_TAG_SHIFT: u32 = 30;
const STR_KIND_ASCII_SAFE: u32 = 0;
const STR_KIND_RAW_UTF8: u32 = 1;
const STR_KIND_UNESCAPED: u32 = 2;

impl StrRef {
    #[inline]
    fn new(kind: u32, off: usize, len: usize) -> Option<Self> {
        if len > STR_LEN_MASK as usize {
            return None;
        }
        let off = u32::try_from(off).ok()?;
        Some(Self { off, tag_len: (kind << STR_TAG_SHIFT) | (len as u32) })
    }

    #[inline]
    fn kind(self) -> u32 {
        self.tag_len >> STR_TAG_SHIFT
    }

    #[inline]
    fn as_str<'a>(self, input: &'a str, unescaped: &'a str) -> &'a str {
        let start = self.off as usize;
        let end = start + ((self.tag_len & STR_LEN_MASK) as usize);
        if self.kind() == STR_KIND_UNESCAPED {
            &unescaped[start..end]
        } else {
            &input[start..end]
        }
    }

    #[inline]
    fn write_to(self, out: &mut Vec<u8>, input: &str, unescaped: &str) {
        let s = self.as_str(input, unescaped);
        if self.kind() == STR_KIND_ASCII_SAFE {
            out.push(b'"');
            out.extend_from_slice(s.as_bytes());
            out.push(b'"');
        } else {
            write_json_str(out, s);
        }
    }
}

/// Compact 12-byte `Copy` flat-arena JSON value (zero per-node heap allocations, zero drop glue).
#[derive(Clone, Copy)]
enum ArenaVal {
    Null,
    Bool(bool),
    Num(u32, u32),
    Str(StrRef),
    Arr(u32, u32),
    Obj(u32, u32),
}

/// Reusable `'static` flat arena pooled across requests so large 64 KB JSON payloads
/// perform zero heap allocations and zero glibc per-thread arena growth.
struct JsonArena {
    arr_items: Vec<ArenaVal>,
    obj_entries: Vec<(StrRef, ArenaVal)>,
    scratch_arr: Vec<ArenaVal>,
    scratch_obj: Vec<(StrRef, ArenaVal)>,
    unescaped: String,
}

impl JsonArena {
    fn new() -> Self {
        Self { arr_items: Vec::new(), obj_entries: Vec::new(), scratch_arr: Vec::new(), scratch_obj: Vec::new(), unescaped: String::new() }
    }

    #[inline]
    fn clear(&mut self) {
        self.arr_items.clear();
        self.obj_entries.clear();
        self.scratch_arr.clear();
        self.scratch_obj.clear();
        self.unescaped.clear();
    }

    fn approx_bytes(&self) -> usize {
        self.arr_items.capacity() * std::mem::size_of::<ArenaVal>()
            + self.obj_entries.capacity() * std::mem::size_of::<(StrRef, ArenaVal)>()
            + self.scratch_arr.capacity() * std::mem::size_of::<ArenaVal>()
            + self.scratch_obj.capacity() * std::mem::size_of::<(StrRef, ArenaVal)>()
            + self.unescaped.capacity()
    }
}

const MAX_POOLED_ARENAS: usize = 4;
const MAX_POOLED_ARENA_BYTES: usize = 512 * 1024;

thread_local! {
    static JSON_ARENA_POOL: RefCell<Vec<JsonArena>> = const { RefCell::new(Vec::new()) };
}

fn take_arena() -> JsonArena {
    JSON_ARENA_POOL.with(|pool| {
        if let Ok(mut pool) = pool.try_borrow_mut()
            && let Some(mut arena) = pool.pop()
        {
            arena.clear();
            return arena;
        }
        JsonArena::new()
    })
}

fn return_arena(mut arena: JsonArena) {
    arena.clear();
    if arena.approx_bytes() > MAX_POOLED_ARENA_BYTES {
        return;
    }
    let dropped = JSON_ARENA_POOL.with(|pool| {
        if let Ok(mut pool) = pool.try_borrow_mut()
            && pool.len() < MAX_POOLED_ARENAS
        {
            pool.push(arena);
            None
        } else {
            Some(arena)
        }
    });
    drop(dropped);
}

/// Parses `input` as JSON (recursion limit 128) and pretty-prints it directly into `out`
/// in Python `json.dumps(val, indent=2, sort_keys=True)` format using a pooled flat arena.
/// Returns `true` on valid JSON, or `false` (leaving `out` untouched) on any syntax error.
pub fn write_pretty_json(out: &mut Vec<u8>, input: &str, depth: usize) -> bool {
    let mut arena = take_arena();
    let mut p = ArenaParser { bytes: input.as_bytes(), s: input, pos: 0, arena: &mut arena, cached_keys: [StrRef { off: 0, tag_len: 0 }; 16], cached_perm: [0u8; 16], cached_len: 0 };
    p.skip_ws();
    let ok = if let Some(root) = p.parse_val(0) {
        p.skip_ws();
        if p.pos == p.bytes.len() {
            p.write_val(out, root, depth);
            true
        } else {
            false
        }
    } else {
        false
    };
    return_arena(arena);
    ok
}

struct ArenaParser<'a> {
    bytes: &'a [u8],
    s: &'a str,
    pos: usize,
    arena: &'a mut JsonArena,
    cached_keys: [StrRef; 16],
    cached_perm: [u8; 16],
    cached_len: u8,
}

impl<'a> ArenaParser<'a> {
    #[inline]
    fn skip_ws(&mut self) {
        let len = self.bytes.len();
        if self.pos >= len || !matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            return;
        }
        self.pos += 1;
        while self.pos + 8 <= len {
            let b = &self.bytes[self.pos..self.pos + 8];
            let w = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            if w == 0x2020_2020_2020_2020 {
                self.pos += 8;
                continue;
            }
            let eq = |target: u64| {
                let x = w ^ target;
                x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
            };
            let ws_mask = eq(0x2020_2020_2020_2020) | eq(0x0909_0909_0909_0909) | eq(0x0a0a_0a0a_0a0a_0a0a) | eq(0x0d0d_0d0d_0d0d_0d0d);
            let non_ws = !ws_mask & 0x8080_8080_8080_8080;
            if non_ws == 0 {
                self.pos += 8;
                continue;
            }
            #[cfg(target_endian = "little")]
            {
                self.pos += non_ws.trailing_zeros() as usize >> 3;
            }
            #[cfg(target_endian = "big")]
            {
                self.pos += non_ws.leading_zeros() as usize >> 3;
            }
            return;
        }
        while self.pos < len && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self, depth: usize) -> Option<ArenaVal> {
        if depth > 128 || self.pos >= self.bytes.len() {
            return None;
        }
        match self.bytes[self.pos] {
            b'n' => self.consume(b"null").then_some(ArenaVal::Null),
            b't' => self.consume(b"true").then_some(ArenaVal::Bool(true)),
            b'f' => self.consume(b"false").then_some(ArenaVal::Bool(false)),
            b'"' => self.parse_str().map(ArenaVal::Str),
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

    #[inline]
    fn parse_str(&mut self) -> Option<StrRef> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        let mut has_escape = false;
        let mut has_non_ascii = false;
        while self.pos < self.bytes.len() {
            self.pos += find_next_escape(&self.bytes[self.pos..]);
            if self.pos >= self.bytes.len() {
                return None;
            }
            let b = self.bytes[self.pos];
            if b == b'"' {
                let end = self.pos;
                self.pos += 1;
                if !has_escape {
                    let kind = if has_non_ascii { STR_KIND_RAW_UTF8 } else { STR_KIND_ASCII_SAFE };
                    return StrRef::new(kind, start, end - start);
                }
                let u_start = self.arena.unescaped.len();
                unescape_json_str_into(&self.s[start..end], &mut self.arena.unescaped)?;
                let u_len = self.arena.unescaped.len() - u_start;
                return StrRef::new(STR_KIND_UNESCAPED, u_start, u_len);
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
            has_non_ascii = true;
            self.pos += 1;
        }
        None
    }

    #[inline]
    fn parse_num(&mut self) -> Option<ArenaVal> {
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
        let off = u32::try_from(start).ok()?;
        let len = u32::try_from(self.pos - start).ok()?;
        Some(ArenaVal::Num(off, len))
    }

    fn parse_arr(&mut self, depth: usize) -> Option<ArenaVal> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Some(ArenaVal::Arr(0, 0));
        }
        let base = self.arena.scratch_arr.len();
        loop {
            self.skip_ws();
            let v = self.parse_val(depth)?;
            self.arena.scratch_arr.push(v);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    let start = u32::try_from(self.arena.arr_items.len()).ok()?;
                    let count = u32::try_from(self.arena.scratch_arr.len() - base).ok()?;
                    self.arena.arr_items.extend_from_slice(&self.arena.scratch_arr[base..]);
                    self.arena.scratch_arr.truncate(base);
                    return Some(ArenaVal::Arr(start, count));
                }
                _ => return None,
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Option<ArenaVal> {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Some(ArenaVal::Obj(0, 0));
        }
        let base = self.arena.scratch_obj.len();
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
            self.arena.scratch_obj.push((k, v));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    let input = self.s;
                    let unescaped = self.arena.unescaped.as_str();
                    let slice = &mut self.arena.scratch_obj[base..];
                    let start = u32::try_from(self.arena.obj_entries.len()).ok()?;
                    let n = slice.len();
                    if n <= 16 && n == self.cached_len as usize {
                        let mut matched = true;
                        for (i, item) in slice.iter().enumerate() {
                            if item.0.as_str(input, unescaped) != self.cached_keys[i].as_str(input, unescaped) {
                                matched = false;
                                break;
                            }
                        }
                        if matched {
                            self.arena.obj_entries.reserve(n);
                            for &idx in &self.cached_perm[..n] {
                                self.arena.obj_entries.push(self.arena.scratch_obj[base + idx as usize]);
                            }
                            self.arena.scratch_obj.truncate(base);
                            return Some(ArenaVal::Obj(start, n as u32));
                        }
                    }
                    let mut needs_sort = false;
                    for i in 1..n {
                        if slice[i - 1].0.as_str(input, unescaped) >= slice[i].0.as_str(input, unescaped) {
                            needs_sort = true;
                            break;
                        }
                    }
                    if !needs_sort {
                        let count = u32::try_from(n).ok()?;
                        self.arena.obj_entries.extend_from_slice(&self.arena.scratch_obj[base..]);
                        self.arena.scratch_obj.truncate(base);
                        return Some(ArenaVal::Obj(start, count));
                    }
                    if n <= 16 {
                        let mut perm = [0u8; 16];
                        for (i, p) in perm[..n].iter_mut().enumerate() {
                            *p = i as u8;
                        }
                        for i in 1..n {
                            let cur = perm[i];
                            let cur_key = slice[cur as usize].0.as_str(input, unescaped);
                            let mut j = i;
                            while j > 0 && slice[perm[j - 1] as usize].0.as_str(input, unescaped) > cur_key {
                                perm[j] = perm[j - 1];
                                j -= 1;
                            }
                            perm[j] = cur;
                        }
                        let mut has_dup = false;
                        for i in 1..n {
                            if slice[perm[i - 1] as usize].0.as_str(input, unescaped) == slice[perm[i] as usize].0.as_str(input, unescaped) {
                                has_dup = true;
                                break;
                            }
                        }
                        if !has_dup {
                            for (i, item) in slice.iter().enumerate() {
                                self.cached_keys[i] = item.0;
                            }
                            self.cached_perm[..n].copy_from_slice(&perm[..n]);
                            self.cached_len = n as u8;
                            self.arena.obj_entries.reserve(n);
                            for &idx in &perm[..n] {
                                self.arena.obj_entries.push(self.arena.scratch_obj[base + idx as usize]);
                            }
                            self.arena.scratch_obj.truncate(base);
                            return Some(ArenaVal::Obj(start, n as u32));
                        }
                        let out_base = self.arena.obj_entries.len();
                        for &idx in &perm[..n] {
                            let (k, v) = self.arena.scratch_obj[base + idx as usize];
                            if self.arena.obj_entries.len() > out_base
                                && let Some(last) = self.arena.obj_entries.last_mut()
                                && last.0.as_str(input, unescaped) == k.as_str(input, unescaped)
                            {
                                last.1 = v;
                                continue;
                            }
                            self.arena.obj_entries.push((k, v));
                        }
                        self.arena.scratch_obj.truncate(base);
                        let count = u32::try_from(self.arena.obj_entries.len() - out_base).ok()?;
                        return Some(ArenaVal::Obj(start, count));
                    }
                    slice.sort_by(|a, b| a.0.as_str(input, unescaped).cmp(b.0.as_str(input, unescaped)));
                    let out_base = self.arena.obj_entries.len();
                    for &(k, v) in &self.arena.scratch_obj[base..] {
                        if self.arena.obj_entries.len() > out_base
                            && let Some(last) = self.arena.obj_entries.last_mut()
                            && last.0.as_str(input, unescaped) == k.as_str(input, unescaped)
                        {
                            last.1 = v;
                            continue;
                        }
                        self.arena.obj_entries.push((k, v));
                    }
                    self.arena.scratch_obj.truncate(base);
                    let count = u32::try_from(self.arena.obj_entries.len() - out_base).ok()?;
                    return Some(ArenaVal::Obj(start, count));
                }
                _ => return None,
            }
        }
    }

    fn write_val(&self, out: &mut Vec<u8>, val: ArenaVal, depth: usize) {
        match val {
            ArenaVal::Null => out.extend_from_slice(b"null"),
            ArenaVal::Bool(true) => out.extend_from_slice(b"true"),
            ArenaVal::Bool(false) => out.extend_from_slice(b"false"),
            ArenaVal::Num(off, len) => {
                let s = off as usize;
                out.extend_from_slice(&self.bytes[s..s + len as usize]);
            }
            ArenaVal::Str(sr) => sr.write_to(out, self.s, &self.arena.unescaped),
            ArenaVal::Arr(start, len) => {
                if len == 0 {
                    out.extend_from_slice(b"[]");
                    return;
                }
                let s = start as usize;
                let e = s + (len as usize);
                out.push(b'[');
                for idx in s..e {
                    if idx > s {
                        write_comma_nl_indent(out, depth + 1);
                    } else {
                        write_nl_indent(out, depth + 1);
                    }
                    self.write_val(out, self.arena.arr_items[idx], depth + 1);
                }
                write_nl_indent(out, depth);
                out.push(b']');
            }
            ArenaVal::Obj(start, len) => {
                if len == 0 {
                    out.extend_from_slice(b"{}");
                    return;
                }
                let s = start as usize;
                let e = s + (len as usize);
                out.push(b'{');
                for idx in s..e {
                    if idx > s {
                        write_comma_nl_indent(out, depth + 1);
                    } else {
                        write_nl_indent(out, depth + 1);
                    }
                    let (k, v) = self.arena.obj_entries[idx];
                    k.write_to(out, self.s, &self.arena.unescaped);
                    out.extend_from_slice(b": ");
                    self.write_val(out, v, depth + 1);
                }
                write_nl_indent(out, depth);
                out.push(b'}');
            }
        }
    }
}

fn parse_u4(b: &[u8]) -> Option<u16> {
    if b.len() < 4 {
        return None;
    }
    let h = |x: u8| crate::hex_nibble(x).map(u16::from);
    Some((h(b[0])? << 12) | (h(b[1])? << 8) | (h(b[2])? << 4) | h(b[3])?)
}

#[inline]
fn find_next_backslash(bytes: &[u8]) -> usize {
    let mut i = 0usize;
    let len = bytes.len();
    while i + 8 <= len {
        let w = u64::from_ne_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]);
        let bs = w ^ 0x5c5c_5c5c_5c5c_5c5c;
        let mask = bs.wrapping_sub(0x0101_0101_0101_0101) & !bs & 0x8080_8080_8080_8080;
        if mask == 0 {
            i += 8;
            continue;
        }
        #[cfg(target_endian = "little")]
        {
            return i + (mask.trailing_zeros() as usize >> 3);
        }
        #[cfg(target_endian = "big")]
        {
            return i + (mask.leading_zeros() as usize >> 3);
        }
    }
    while i < len {
        if bytes[i] == b'\\' {
            return i;
        }
        i += 1;
    }
    len
}

fn unescape_json_str_into(raw: &str, out: &mut String) -> Option<()> {
    let bytes = raw.as_bytes();
    out.reserve(raw.len());
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        i += find_next_backslash(&bytes[i..]);
        if i >= bytes.len() {
            break;
        }
        if i > start {
            out.push_str(&raw[start..i]);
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
        start = i;
    }
    if start < bytes.len() {
        out.push_str(&raw[start..]);
    }
    Some(())
}
