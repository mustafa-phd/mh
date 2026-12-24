//! RFC 9218 §4 HTTP Extensible Priority parser and encoder.

use crate::{is_ctl_byte, trim_ows, ByteSink, SinkOverflow};

/// Canonical RFC 9218 §4 HTTP Extensible Priority parameters (`u` urgency `0..=7`, `i` incremental delivery).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExtensiblePriority {
    /// Urgency level (`0` = highest, `7` = lowest, default `3`).
    pub urgency: u8,
    /// Whether response bytes can be processed incrementally (default `false`).
    pub incremental: bool,
}

impl Default for ExtensiblePriority {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl ExtensiblePriority {
    /// Default RFC 9218 priority (`urgency = 3`, `incremental = false`).
    pub const DEFAULT: Self = Self { urgency: 3, incremental: false };

    /// Creates a validated [`ExtensiblePriority`], clamping `urgency` to `0..=7`.
    #[inline(always)]
    pub const fn new(urgency: u8, incremental: bool) -> Self {
        Self { urgency: if urgency > 7 { 7 } else { urgency }, incremental }
    }

    /// Parses an RFC 9218 §4 Structured Fields Dictionary (`Priority` header or `PRIORITY_UPDATE` payload) in a single O(n) pass.
    ///
    /// Returns `None` if `input` contains forbidden ASCII control characters (`< 0x20` except `HTAB`, or `0x7f`)
    /// or an unclosed quoted string. Unknown dictionary members, parameters, or out-of-range values are ignored per RFC 9218 §4.
    #[inline]
    pub fn parse(input: &[u8]) -> Option<Self> {
        let mut out = Self::DEFAULT;
        let mut start = 0usize;
        let mut i = 0usize;
        let mut in_quote = false;
        while i <= input.len() {
            if i < input.len() {
                let b = input[i];
                if is_ctl_byte(b) {
                    return None;
                }
                if in_quote {
                    if b == b'\\' {
                        if is_ctl_byte(*input.get(i + 1)?) {
                            return None;
                        }
                        i += 2;
                        continue;
                    }
                    if b == b'"' {
                        in_quote = false;
                    }
                    i += 1;
                    continue;
                }
                if b == b'"' {
                    in_quote = true;
                    i += 1;
                    continue;
                }
                if b != b',' {
                    i += 1;
                    continue;
                }
            } else if in_quote {
                return None;
            }
            let item = trim_ows(&input[start..i]);
            start = i + 1;
            i += 1;
            if item.is_empty() {
                continue;
            }
            let bare = trim_ows(item.split(|&b| b == b';').next().unwrap_or(item));
            if let Some(eq) = bare.iter().position(|&b| b == b'=') {
                match (trim_ows(&bare[..eq]), trim_ows(&bare[eq + 1..])) {
                    (b"u", v) if v.len() == 1 && (b'0'..=b'7').contains(&v[0]) => out.urgency = v[0] - b'0',
                    (b"i", b"?1") => out.incremental = true,
                    (b"i", b"?0") => out.incremental = false,
                    _ => {}
                }
            } else if bare == b"i" {
                out.incremental = true;
            }
        }
        Some(out)
    }

    /// Alias for [`Self::parse`] matching HTTP/2 `StreamPriority::try_parse`.
    #[inline]
    pub fn try_parse(input: &[u8]) -> Option<Self> {
        Self::parse(input)
    }

    /// Parses an RFC 9218 §4 priority value, falling back to [`Self::DEFAULT`] if `input` is malformed.
    #[inline]
    pub fn parse_or_default(input: &[u8]) -> Self {
        Self::parse(input).unwrap_or_default()
    }

    /// Serializes this [`ExtensiblePriority`] into RFC 9218 Structured Fields wire bytes in `out`.
    ///
    /// Omits default fields (`u=3`, `i=?0`) so the default priority encodes as 0 bytes.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, SinkOverflow> {
        let u = self.urgency.min(7);
        let mut buf = [0u8; 6];
        let len = match (u != Self::DEFAULT.urgency, self.incremental) {
            (false, false) => 0,
            (true, false) => {
                buf[..3].copy_from_slice(&[b'u', b'=', b'0' + u]);
                3
            }
            (false, true) => {
                buf[0] = b'i';
                1
            }
            (true, true) => {
                buf[..6].copy_from_slice(&[b'u', b'=', b'0' + u, b',', b' ', b'i']);
                6
            }
        };
        if len > 0 {
            out.try_extend_from_slice(&buf[..len])?;
        }
        Ok(len)
    }
}
