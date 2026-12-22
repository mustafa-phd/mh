//! Cold syntax diagnostics for HTTP/1.x request and response heads.
//!
//! The hot-path parsers (`parse_request`, `parse_response`) return a compact
//! `span::Error` without byte offsets or syntax categories so `Result<usize, Error>`
//! stays 16 bytes with zero overhead. When a parse fails with `Error::Invalid`,
//! callers may invoke [`diagnose_request`] or [`diagnose_response`] on the same
//! buffer to pinpoint the exact failing [`SyntaxErrorKind`] and 0-based byte offset.

use core::fmt;

/// Category of an HTTP/1.x syntax failure reported by [`SyntaxDiagnostic`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyntaxErrorKind {
    /// Invalid or empty HTTP request method token.
    Method,
    /// Invalid or empty HTTP request-target (path).
    Path,
    /// Invalid HTTP version (expected `HTTP/1.0` or `HTTP/1.1`).
    Version,
    /// Invalid HTTP response status code or delimiter.
    Status,
    /// Invalid byte in HTTP response reason phrase.
    Reason,
    /// Invalid or empty header field name (or obsolete line folding).
    HeaderName,
    /// Invalid byte in header field value.
    HeaderValue,
    /// Invalid line ending (e.g. bare CR not followed by LF).
    NewLine,
    /// Header count exceeded the configured cap.
    TooManyHeaders,
    /// Message head did not complete within the 1 MiB parser limit.
    HeadTooLarge,
}

impl fmt::Display for SyntaxErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match *self {
            SyntaxErrorKind::Method => "invalid HTTP method",
            SyntaxErrorKind::Path => "invalid HTTP request path",
            SyntaxErrorKind::Version => "invalid HTTP version",
            SyntaxErrorKind::Status => "invalid HTTP status code",
            SyntaxErrorKind::Reason => "invalid HTTP reason phrase",
            SyntaxErrorKind::HeaderName => "invalid HTTP header name",
            SyntaxErrorKind::HeaderValue => "invalid HTTP header value",
            SyntaxErrorKind::NewLine => "invalid HTTP line ending",
            SyntaxErrorKind::TooManyHeaders => "too many HTTP headers",
            SyntaxErrorKind::HeadTooLarge => "HTTP head too large",
        })
    }
}

/// Pinpointed syntax error returned by the cold diagnostic entry points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyntaxDiagnostic {
    /// Category of the syntax failure.
    pub kind: SyntaxErrorKind,
    /// 0-based byte offset in the input buffer where the error occurred.
    pub offset: usize,
}

impl fmt::Display for SyntaxDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte offset {}", self.kind, self.offset)
    }
}

impl core::error::Error for SyntaxDiagnostic {}

enum DiagOutcome {
    Valid,
    Incomplete,
    Invalid(SyntaxDiagnostic),
}

#[inline]
fn err(kind: SyntaxErrorKind, offset: usize) -> DiagOutcome {
    DiagOutcome::Invalid(SyntaxDiagnostic { kind, offset })
}

fn diag_leading_empty_lines(buf: &[u8]) -> Result<usize, DiagOutcome> {
    let total = buf.len();
    let mut pos = 0usize;
    loop {
        if pos >= total {
            return Err(DiagOutcome::Incomplete);
        }
        let b = buf[pos];
        if b == b'\r' {
            if pos + 1 >= total {
                return Err(DiagOutcome::Incomplete);
            }
            if buf[pos + 1] != b'\n' {
                return Err(err(SyntaxErrorKind::NewLine, pos + 1));
            }
            pos += 2;
        } else if b == b'\n' {
            pos += 1;
        } else {
            return Ok(pos);
        }
    }
}

fn diag_version(buf: &[u8], pos: usize) -> Result<usize, DiagOutcome> {
    const PREFIX: &[u8; 7] = b"HTTP/1.";
    let total = buf.len();
    for (i, &expected) in PREFIX.iter().enumerate() {
        if pos + i >= total {
            return Err(DiagOutcome::Incomplete);
        }
        if buf[pos + i] != expected {
            return Err(err(SyntaxErrorKind::Version, pos + i));
        }
    }
    if pos + 7 >= total {
        return Err(DiagOutcome::Incomplete);
    }
    let minor = buf[pos + 7];
    if minor != b'0' && minor != b'1' {
        return Err(err(SyntaxErrorKind::Version, pos + 7));
    }
    Ok(pos + 8)
}

fn diag_newline(buf: &[u8], pos: usize) -> Result<usize, DiagOutcome> {
    let total = buf.len();
    if pos >= total {
        return Err(DiagOutcome::Incomplete);
    }
    let b = buf[pos];
    if b == b'\r' {
        if pos + 1 >= total {
            return Err(DiagOutcome::Incomplete);
        }
        if buf[pos + 1] != b'\n' {
            return Err(err(SyntaxErrorKind::NewLine, pos + 1));
        }
        Ok(pos + 2)
    } else if b == b'\n' {
        Ok(pos + 1)
    } else {
        Err(err(SyntaxErrorKind::NewLine, pos))
    }
}

fn diag_headers(buf: &[u8], mut pos: usize, max_headers: usize) -> DiagOutcome {
    let total = buf.len();
    let mut count = 0usize;
    loop {
        if pos >= total {
            return DiagOutcome::Incomplete;
        }
        let b0 = buf[pos];
        if b0 == b'\r' {
            if pos + 1 >= total {
                return DiagOutcome::Incomplete;
            }
            if buf[pos + 1] != b'\n' {
                return err(SyntaxErrorKind::NewLine, pos + 1);
            }
            return DiagOutcome::Valid;
        }
        if b0 == b'\n' {
            return DiagOutcome::Valid;
        }
        if b0 <= 32 {
            return err(SyntaxErrorKind::HeaderName, pos);
        }
        if count >= max_headers {
            return err(SyntaxErrorKind::TooManyHeaders, pos);
        }
        let nstart = pos;
        let colon_pos = loop {
            if pos >= total {
                return DiagOutcome::Incomplete;
            }
            let b = buf[pos];
            if crate::TOKEN_MAP[b as usize] {
                pos += 1;
                continue;
            }
            if b == b':' {
                if pos == nstart {
                    return err(SyntaxErrorKind::HeaderName, nstart);
                }
                break pos;
            }
            return err(SyntaxErrorKind::HeaderName, pos);
        };
        pos = colon_pos + 1;
        while pos < total && (buf[pos] == b' ' || buf[pos] == b'\t') {
            pos += 1;
        }
        if pos >= total {
            return DiagOutcome::Incomplete;
        }
        loop {
            if pos >= total {
                return DiagOutcome::Incomplete;
            }
            let b = buf[pos];
            if b == b'\r' {
                if pos + 1 >= total {
                    return DiagOutcome::Incomplete;
                }
                if buf[pos + 1] != b'\n' {
                    return err(SyntaxErrorKind::NewLine, pos + 1);
                }
                pos += 2;
                break;
            }
            if b == b'\n' {
                pos += 1;
                break;
            }
            if !(b == 9 || b > 31) || b == 127 {
                return err(SyntaxErrorKind::HeaderValue, pos);
            }
            pos += 1;
        }
        count += 1;
    }
}

fn diag_request_core(buf: &[u8], max_headers: usize) -> DiagOutcome {
    let total = buf.len();
    let mut pos = match diag_leading_empty_lines(buf) {
        Ok(p) => p,
        Err(out) => return out,
    };

    // Method: 1+ tchar bytes ended by SP.
    let mstart = pos;
    loop {
        if pos >= total {
            return DiagOutcome::Incomplete;
        }
        let b = buf[pos];
        if b == b' ' {
            if pos == mstart {
                return err(SyntaxErrorKind::Method, mstart);
            }
            pos += 1;
            break;
        }
        if !crate::TOKEN_MAP[b as usize] {
            return err(SyntaxErrorKind::Method, pos);
        }
        pos += 1;
    }

    // Path: 1+ bytes in 33..=126 ended by SP.
    let pstart = pos;
    loop {
        if pos >= total {
            return DiagOutcome::Incomplete;
        }
        let b = buf[pos];
        if b == b' ' {
            if pos == pstart {
                return err(SyntaxErrorKind::Path, pstart);
            }
            pos += 1;
            break;
        }
        if !(33..=126).contains(&b) {
            return err(SyntaxErrorKind::Path, pos);
        }
        pos += 1;
    }

    // Version + CRLF/LF.
    pos = match diag_version(buf, pos) {
        Ok(p) => p,
        Err(out) => return out,
    };
    pos = match diag_newline(buf, pos) {
        Ok(p) => p,
        Err(out) => return out,
    };

    diag_headers(buf, pos, max_headers)
}

fn diag_response_core(buf: &[u8], max_headers: usize) -> DiagOutcome {
    let total = buf.len();
    let mut pos = match diag_leading_empty_lines(buf) {
        Ok(p) => p,
        Err(out) => return out,
    };

    // Version.
    pos = match diag_version(buf, pos) {
        Ok(p) => p,
        Err(out) => return out,
    };

    // SP before status code.
    if pos >= total {
        return DiagOutcome::Incomplete;
    }
    if buf[pos] != b' ' {
        return err(SyntaxErrorKind::Status, pos);
    }
    pos += 1;

    // 3 ASCII digits for status code.
    for i in 0..3 {
        if pos + i >= total {
            return DiagOutcome::Incomplete;
        }
        if !buf[pos + i].is_ascii_digit() {
            return err(SyntaxErrorKind::Status, pos + i);
        }
    }
    pos += 3;

    // Optional SP + reason phrase, then CRLF/LF.
    if pos >= total {
        return DiagOutcome::Incomplete;
    }
    let b = buf[pos];
    if b == b' ' {
        pos += 1;
        loop {
            if pos >= total {
                return DiagOutcome::Incomplete;
            }
            let rb = buf[pos];
            if rb == b'\r' {
                if pos + 1 >= total {
                    return DiagOutcome::Incomplete;
                }
                if buf[pos + 1] != b'\n' {
                    return err(SyntaxErrorKind::NewLine, pos + 1);
                }
                pos += 2;
                break;
            }
            if rb == b'\n' {
                pos += 1;
                break;
            }
            if !(rb == 9 || rb > 31) || rb == 127 {
                return err(SyntaxErrorKind::Reason, pos);
            }
            pos += 1;
        }
    } else if b == b'\r' {
        if pos + 1 >= total {
            return DiagOutcome::Incomplete;
        }
        if buf[pos + 1] != b'\n' {
            return err(SyntaxErrorKind::NewLine, pos + 1);
        }
        pos += 2;
    } else if b == b'\n' {
        pos += 1;
    } else {
        return err(SyntaxErrorKind::Status, pos);
    }

    diag_headers(buf, pos, max_headers)
}

#[inline]
fn finalize_diag(buf_len: usize, outcome: DiagOutcome) -> Option<SyntaxDiagnostic> {
    match outcome {
        DiagOutcome::Valid => None,
        DiagOutcome::Incomplete => {
            if buf_len > crate::simd::MAX_TOTAL {
                Some(SyntaxDiagnostic {
                    kind: SyntaxErrorKind::HeadTooLarge,
                    offset: crate::simd::MAX_TOTAL,
                })
            } else {
                None
            }
        }
        DiagOutcome::Invalid(d) => Some(d),
    }
}

/// Diagnoses a syntax failure in an HTTP/1.x request head using the default
/// header cap (`48`).
///
/// Returns `None` if `buf` is a valid or `Incomplete` request head within
/// the 1 MiB limit, or `Some(SyntaxDiagnostic)` pinpointing the first error.
#[cold]
#[inline(never)]
pub fn diagnose_request(buf: &[u8]) -> Option<SyntaxDiagnostic> {
    diagnose_request_with_cap(buf, super::MAX_HEADERS)
}

/// Diagnoses a syntax failure in an HTTP/1.x request head with a custom
/// `max_headers` cap (matching `RequestN<N>`).
///
/// Returns `None` if `buf` is a valid or `Incomplete` request head within
/// the 1 MiB limit, or `Some(SyntaxDiagnostic)` pinpointing the first error.
#[cold]
#[inline(never)]
pub fn diagnose_request_with_cap(buf: &[u8], max_headers: usize) -> Option<SyntaxDiagnostic> {
    let head = if buf.len() > crate::simd::MAX_TOTAL {
        &buf[..crate::simd::MAX_TOTAL]
    } else {
        buf
    };
    finalize_diag(buf.len(), diag_request_core(head, max_headers))
}

/// Diagnoses a syntax failure in an HTTP/1.x response head using the default
/// header cap (`48`).
///
/// Returns `None` if `buf` is a valid or `Incomplete` response head within
/// the 1 MiB limit, or `Some(SyntaxDiagnostic)` pinpointing the first error.
#[cold]
#[inline(never)]
pub fn diagnose_response(buf: &[u8]) -> Option<SyntaxDiagnostic> {
    diagnose_response_with_cap(buf, super::MAX_HEADERS)
}

/// Diagnoses a syntax failure in an HTTP/1.x response head with a custom
/// `max_headers` cap (matching `ResponseN<N>`).
///
/// Returns `None` if `buf` is a valid or `Incomplete` response head within
/// the 1 MiB limit, or `Some(SyntaxDiagnostic)` pinpointing the first error.
#[cold]
#[inline(never)]
pub fn diagnose_response_with_cap(buf: &[u8], max_headers: usize) -> Option<SyntaxDiagnostic> {
    let head = if buf.len() > crate::simd::MAX_TOTAL {
        &buf[..crate::simd::MAX_TOTAL]
    } else {
        buf
    };
    finalize_diag(buf.len(), diag_response_core(head, max_headers))
}
