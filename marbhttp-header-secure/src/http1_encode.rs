//! Outbound HTTP/1.1 request and response head validation and encoding.
//!
//! # Examples
//! ```
//! use marbhttp_header_secure::{encode_http1_request_head, SecureConfig, SliceSink};
//! let mut buf = [0u8; 128];
//! let mut sink = SliceSink::new(&mut buf);
//! let n = encode_http1_request_head(b"GET", b"/", &[(b"host", b"example.com")], &SecureConfig::new(), &mut sink).unwrap();
//! assert_eq!(&sink.as_slice()[..n], b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n");
//! ```

use crate::{
    _swar, classify_name_kind, codec, compact_items, doc_enum, ensure, host_valid,
    sink::write_atomic,
    tchar_name_valid_no_us, trim_slice, uri,
    validate::{validate_method_slice, FramingState, NameKind, FS_HOST},
    value_control_free, ByteSink, ParseError, SecureConfig, SecureError, SinkOverflow, Span,
};

compact_items! {
    doc_enum! { /// Error returned by outbound HTTP/1.1 head encoders.
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum Http1EncodeError {
            Security(SecureError) => "Outbound head violated RFC 9112 / [`SecureConfig`] syntax, framing, or limit rules.";
            BufferTooSmall => "Destination [`ByteSink`] did not have enough capacity.";
        } }
    impl core::fmt::Display for Http1EncodeError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { match self { Self::Security(e) => core::fmt::Display::fmt(e, f), Self::BufferTooSmall => f.write_str("destination byte sink overflow") } } }
    impl core::error::Error for Http1EncodeError { fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { if let Self::Security(e) = self { Some(e) } else { None } } }
    impl From<SecureError> for Http1EncodeError { #[inline(always)] fn from(e: SecureError) -> Self { Self::Security(e) } }
    impl From<SinkOverflow> for Http1EncodeError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall } }
    #[doc = "Returns the canonical RFC 9110 reason phrase for standard HTTP status codes, or `\"\"` for unknown codes."] #[inline] pub const fn canonical_reason(status: u16) -> &'static str {
        match status {
            100 => "Continue", 101 => "Switching Protocols", 102 => "Processing", 103 => "Early Hints",
            200 => "OK", 201 => "Created", 202 => "Accepted", 203 => "Non-Authoritative Information", 204 => "No Content", 205 => "Reset Content", 206 => "Partial Content", 207 => "Multi-Status", 208 => "Already Reported", 226 => "IM Used",
            300 => "Multiple Choices", 301 => "Moved Permanently", 302 => "Found", 303 => "See Other", 304 => "Not Modified", 305 => "Use Proxy", 307 => "Temporary Redirect", 308 => "Permanent Redirect",
            400 => "Bad Request", 401 => "Unauthorized", 402 => "Payment Required", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed", 406 => "Not Acceptable", 407 => "Proxy Authentication Required",
            408 => "Request Timeout", 409 => "Conflict", 410 => "Gone", 411 => "Length Required", 412 => "Precondition Failed", 413 => "Content Too Large", 414 => "URI Too Long", 415 => "Unsupported Media Type",
            416 => "Range Not Satisfiable", 417 => "Expectation Failed", 418 => "I'm a teapot", 421 => "Misdirected Request", 422 => "Unprocessable Content", 423 => "Locked", 424 => "Failed Dependency", 425 => "Too Early",
            426 => "Upgrade Required", 428 => "Precondition Required", 429 => "Too Many Requests", 431 => "Request Header Fields Too Large", 451 => "Unavailable For Legal Reasons",
            500 => "Internal Server Error", 501 => "Not Implemented", 502 => "Bad Gateway", 503 => "Service Unavailable", 504 => "Gateway Timeout", 505 => "HTTP Version Not Supported",
            506 => "Variant Also Negotiates", 507 => "Insufficient Storage", 508 => "Loop Detected", 510 => "Not Extended", 511 => "Network Authentication Required", _ => "",
        } }
    #[inline(always)] fn validate_one_header<'a, const PREVALIDATED: bool>(name: &'a [u8], value: &'a [u8], fr: &mut FramingState, cfg: &SecureConfig, is_req: bool, may_have_us: bool, host_val: &mut Option<&'a [u8]>) -> Result<(), SecureError> {
        ensure!(name.len() <= cfg.max_name && value.len() <= cfg.max_value, SecureError::TooLarge);
        let us = if PREVALIDATED { may_have_us && name.contains(&b'_') } else { ensure!(!name.is_empty(), SecureError::MalformedHeaderName); let u = tchar_name_valid_no_us(name)?; ensure!(value_control_free(value), SecureError::MalformedHeaderValue); u };
        if us || _swar::maybe_security_header_first(name.len(), name[0]) {
            let kind = if us { NameKind::Other } else { classify_name_kind(name) }; if us || kind != NameKind::Other {
                let vb = trim_slice(value, 0).0; if !us && kind == NameKind::Host && is_req {
                    ensure!((fr.flags & FS_HOST) == 0, SecureError::DuplicateHost); ensure!(host_valid(vb), SecureError::MalformedHost);
                    (fr.flags, *host_val) = (fr.flags | FS_HOST, Some(vb));
                } else if us || !fr.try_fast_slice(Span::default(), vb, 1, kind) { fr.apply_cold(name, vb, Span::default(), 1, (us, kind))?; } }
        } Ok(()) }
    #[cfg(feature = "alloc")] #[inline(always)] fn validate_outbound_headers<'a, const PREVALIDATED: bool, I: ExactSizeIterator<Item = (&'a [u8], &'a [u8])>>(headers: I, fr: &mut FramingState, cfg: &SecureConfig, is_req: bool, may_have_us: bool) -> Result<(usize, Option<&'a [u8]>), SecureError> {
        ensure!(headers.len() <= cfg.max_headers, SecureError::TooLarge); let (mut total, mut host_val) = (0usize, None); for (name, value) in headers {
            validate_one_header::<PREVALIDATED>(name, value, fr, cfg, is_req, may_have_us, &mut host_val)?;
            total = total.checked_add(name.len()).and_then(|n| n.checked_add(value.len())).and_then(|n| n.checked_add(4)).ok_or(SecureError::TooLarge)?;
        } Ok((total, host_val)) }
    #[inline(always)] pub(crate) const fn http1_status_prefix(status: u16) -> [u8; 13] {
        [b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'0' + (status / 100) as u8, b'0' + ((status / 10) % 10) as u8, b'0' + (status % 10) as u8, b' '] }
    #[cfg(feature = "alloc")] #[inline] fn write_http1_head_extend<'a, I: IntoIterator<Item = (&'a [u8], &'a [u8])>, S: ByteSink + ?Sized>(start_line: &[&[u8]], headers: I, out: &mut S) -> Result<(), SinkOverflow> {
        write_atomic(out, |o| { for s in start_line { o.try_extend_from_slice(s)?; } for (n, v) in headers { for s in [n, b": ", v, b"\r\n"] { o.try_extend_from_slice(s)?; } } o.try_extend_from_slice(b"\r\n") })?; Ok(())
    }
    #[inline(always)] pub(crate) fn write_hdr_to(dst: &mut [u8], p: &mut usize, n: &[u8], v: &[u8]) {
        codec::copy_short_inline(&mut dst[*p..*p + n.len()], n); *p += n.len(); (dst[*p], dst[*p + 1]) = (b':', b' '); *p += 2;
        codec::copy_short_inline(&mut dst[*p..*p + v.len()], v); *p += v.len(); (dst[*p], dst[*p + 1]) = (b'\r', b'\n'); *p += 2; }
    #[cfg(feature = "alloc")] #[inline(always)] fn write_http1_head_slice<'a, I: IntoIterator<Item = (&'a [u8], &'a [u8])>>(start_line: &[&[u8]], headers: I, dst: &mut [u8]) {
        let mut p = 0usize; for s in start_line { codec::copy_short_inline(&mut dst[p..p + s.len()], s); p += s.len(); }
        for (n, v) in headers { write_hdr_to(dst, &mut p, n, v); } (dst[p], dst[p + 1]) = (b'\r', b'\n'); }
    #[cfg(feature = "alloc")] #[inline(always)] pub(crate) fn write_http1_head<'a, I: IntoIterator<Item = (&'a [u8], &'a [u8])>, S: ByteSink + ?Sized>(start_line: &[&[u8]], total: usize, headers: I, out: &mut S) -> Result<(), SinkOverflow> {
        if let Some(dst) = out.try_claim_slice(total) { write_http1_head_slice(start_line, headers, dst); return Ok(()); }
        if total <= 512 { let mut tmp = [0u8; 512]; write_http1_head_slice(start_line, headers, &mut tmp[..total]); return out.try_extend_from_slice(&tmp[..total]); }
        out.reserve(total); write_http1_head_extend(start_line, headers, out) }
    #[inline(always)] fn write_one_hdr_sink<S: ByteSink + ?Sized>(n: &[u8], v: &[u8], out: &mut S) -> Result<(), SinkOverflow> {
        let len = n.len() + v.len() + 4;
        if !out.is_unbounded() && let Some(dst) = out.try_claim_slice(len) { let mut p = 0usize; write_hdr_to(dst, &mut p, n, v); return Ok(()); }
        if len <= 256 { let (mut tmp, mut p) = ([0u8; 256], 0usize); write_hdr_to(&mut tmp, &mut p, n, v); return out.try_extend_from_slice(&tmp[..len]); }
        out.try_extend_from_slice(n)?; out.try_extend_from_slice(b": ")?; out.try_extend_from_slice(v)?; out.try_extend_from_slice(b"\r\n") }
    #[inline(always)] fn write_parts_sink<S: ByteSink + ?Sized>(parts: &[&[u8]], len: usize, out: &mut S) -> Result<(), SinkOverflow> {
        if !out.is_unbounded() && let Some(dst) = out.try_claim_slice(len) {
            let mut p = 0usize; for s in parts { codec::copy_short_inline(&mut dst[p..p + s.len()], s); p += s.len(); } return Ok(());
        }
        if len <= 256 {
            let (mut tmp, mut p) = ([0u8; 256], 0usize); for s in parts { codec::copy_short_inline(&mut tmp[p..p + s.len()], s); p += s.len(); }
            return out.try_extend_from_slice(&tmp[..len]);
        }
        for s in parts { out.try_extend_from_slice(s)?; } Ok(()) }
    #[inline(always)] fn finish_req_checks(method: &[u8], target: &[u8], hv: &[u8], cl: Option<u64>, te: bool, cfg: &SecureConfig) -> Result<(), Http1EncodeError> {
        ensure!(!((cl.is_some() || te) && method == b"CONNECT"), Http1EncodeError::Security(SecureError::UnexpectedBody));
        ensure!(!target.is_empty(), Http1EncodeError::Security(SecureError::MalformedRequestTarget));
        ensure!(target.len() <= cfg.max_target, Http1EncodeError::Security(SecureError::TargetTooLarge));
        if target[0] == b'/' { ensure!(method != b"CONNECT" && uri::origin_target_valid(target, 0, target.len(), cfg.allow_browser_target), Http1EncodeError::Security(SecureError::MalformedRequestTarget)); }
        else { uri::validate_target_non_origin(hv, method, target, Some(Span { off: 0, len: hv.len() as u32 }), cfg.allow_browser_target)?; } Ok(()) }
    #[cfg(feature = "alloc")] #[inline(always)] fn encode_http1_request_head_iter<'a, const PREVALIDATED: bool, I: ExactSizeIterator<Item = (&'a [u8], &'a [u8])> + Clone, S: ByteSink + ?Sized>(method: &[u8], target: &[u8], headers: I, cfg: &SecureConfig, may_have_us: bool, out: &mut S) -> Result<usize, Http1EncodeError> {
        validate_method_slice(method, cfg)?; let mut fr = FramingState::new(cfg);
        let (hdr_bytes, host_val) = validate_outbound_headers::<PREVALIDATED, _>(headers.clone(), &mut fr, cfg, true, may_have_us)?; let (cl, te) = fr.finish_framing(1, None)?;
        let hv = host_val.ok_or(Http1EncodeError::Security(SecureError::MissingHost))?; finish_req_checks(method, target, hv, cl, te, cfg)?;
        let total = method.len().checked_add(1).and_then(|n| n.checked_add(target.len())).and_then(|n| n.checked_add(13)).and_then(|n| n.checked_add(hdr_bytes)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
        write_http1_head(&[method, b" ", target, b" HTTP/1.1\r\n"], total, headers, out)?; Ok(total) }
    #[cfg(feature = "alloc")] #[inline(always)] fn encode_http1_response_head_iter<'a, const PREVALIDATED: bool, I: ExactSizeIterator<Item = (&'a [u8], &'a [u8])> + Clone, S: ByteSink + ?Sized>(status: u16, headers: I, cfg: &SecureConfig, may_have_us: bool, out: &mut S) -> Result<usize, Http1EncodeError> {
        ensure!((100..=599).contains(&status), Http1EncodeError::Security(SecureError::Parse(ParseError::Invalid))); let mut fr = FramingState::new_response(cfg);
        let (hdr_bytes, _) = validate_outbound_headers::<PREVALIDATED, _>(headers.clone(), &mut fr, cfg, false, may_have_us)?; fr.finish_framing(1, Some(status))?;
        let (reason, prefix) = (canonical_reason(status).as_bytes(), http1_status_prefix(status));
        let total = prefix.len().checked_add(reason.len()).and_then(|n| n.checked_add(4)).and_then(|n| n.checked_add(hdr_bytes)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
        write_http1_head(&[prefix.as_slice(), reason, b"\r\n"], total, headers, out)?; Ok(total) }
    #[cfg(feature = "alloc")] type MapSecFast<'a> = (Option<u64>, bool, Option<&'a [u8]>);
    #[cfg(feature = "alloc")] #[inline(always)] fn validate_map_sec_fast<'a>(headers: &'a crate::HeaderMap, cfg: &SecureConfig, is_req: bool, status: Option<u16>) -> Option<MapSecFast<'a>> {
        if headers.may_have_underscore() || headers.max_name_len() > cfg.max_name || headers.max_val_len() > cfg.max_value { return None; }
        let sm = headers.sec_mask(); if is_req && (sm & 1) == 0 { return None; }
        let (mut fr, mut host_val) = (if is_req { FramingState::new(cfg) } else { FramingState::new_response(cfg) }, None);
        if is_req && (sm & 1) != 0 && !headers.for_each_known_entry(crate::KnownHeader::Host, |_, v| {
            let vb = trim_slice(v, 0).0;
            if host_val.is_some() || !host_valid(vb) { return false; }
            (fr.flags, host_val) = (fr.flags | FS_HOST, Some(vb)); true
        }) { return None; }
        macro_rules! check_sec { ($bit:literal, $kh:ident, $nk:ident) => {
            if (sm & (1 << $bit)) != 0 && !headers.for_each_known_entry(crate::KnownHeader::$kh, |n, v| {
                let vb = trim_slice(v, 0).0;
                fr.try_fast_slice(Span::default(), vb, 1, NameKind::$nk) || fr.apply_cold(n, vb, Span::default(), 1, (false, NameKind::$nk)).is_ok()
            }) { return None; }
        }; }
        if (sm & !1) != 0 {
            check_sec!(1, Connection, Connection);
            check_sec!(2, ContentLength, ContentLength);
            check_sec!(3, TransferEncoding, TransferEncoding);
            check_sec!(4, Upgrade, Upgrade);
            if is_req { check_sec!(5, Expect, Expect); }
            if (sm & (1 << 6)) != 0 { fr.try_fast_slice(Span::default(), b"", 1, NameKind::Http2Settings); }
        }
        let (cl, te) = fr.finish_framing(1, status).ok()?;
        Some((cl, te, host_val)) }
    #[cfg(feature = "alloc")] #[inline(always)] fn write_http1_head_map<S: ByteSink + ?Sized>(start_line: &[&[u8]], total: usize, headers: &crate::HeaderMap, out: &mut S) -> Result<(), SinkOverflow> {
        if let Some(dst) = out.try_claim_slice(total) {
            let mut p = 0usize; for s in start_line { codec::copy_short_inline(&mut dst[p..p + s.len()], s); p += s.len(); }
            headers.write_all_headers(dst, &mut p); (dst[p], dst[p + 1]) = (b'\r', b'\n'); return Ok(());
        }
        if total <= 512 {
            let (mut tmp, mut p) = ([0u8; 512], 0usize); for s in start_line { codec::copy_short_inline(&mut tmp[p..p + s.len()], s); p += s.len(); }
            headers.write_all_headers(&mut tmp[..total], &mut p); (tmp[p], tmp[p + 1]) = (b'\r', b'\n'); return out.try_extend_from_slice(&tmp[..total]);
        }
        out.reserve(total); write_http1_head_extend(start_line, headers.iter(), out) }
    #[cfg(feature = "alloc")] #[inline(always)] fn try_encode_map_direct<S: ByteSink + ?Sized>(start_line: &[&[u8]], total: usize, headers: &crate::HeaderMap, cfg: &SecureConfig, is_req: bool, out: &mut S, finish: impl FnOnce(&FramingState, Option<&[u8]>) -> Result<(), Http1EncodeError>) -> Option<Result<usize, Http1EncodeError>> {
        let start = out.len(); let dst = out.try_claim_slice(total)?;
        let (mut fr, mut p, mut host_val, may_us) = (if is_req { FramingState::new(cfg) } else { FramingState::new_response(cfg) }, 0usize, None, headers.may_have_underscore());
        let res = (|| {
            for s in start_line { codec::copy_short_inline(&mut dst[p..p + s.len()], s); p += s.len(); }
            for (n, v) in headers.iter() { validate_one_header::<true>(n, v, &mut fr, cfg, is_req, may_us, &mut host_val)?; write_hdr_to(dst, &mut p, n, v); }
            (dst[p], dst[p + 1]) = (b'\r', b'\n'); finish(&fr, host_val) })();
        Some(match res { Ok(()) => Ok(total), Err(e) => { out.truncate(start); Err(e) } }) }
    #[doc = "Validates and encodes an outbound HTTP/1.1 request head into `out` in a single pass with atomic rollback on error, returning bytes written."]
    pub fn encode_http1_request_head<S: ByteSink + ?Sized>(method: &[u8], target: &[u8], headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
        validate_method_slice(method, cfg)?; ensure!(headers.len() <= cfg.max_headers, Http1EncodeError::Security(SecureError::TooLarge));
        let base = method.len().checked_add(1).and_then(|n| n.checked_add(target.len())).and_then(|n| n.checked_add(13)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        ensure!(base <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
        if out.is_unbounded() { out.reserve(base.saturating_add(headers.len().saturating_mul(48))); }
        write_atomic(out, |o| {
            write_parts_sink(&[method, b" ", target, b" HTTP/1.1\r\n"], base - 2, o)?;
            let (mut fr, mut total, mut host_val) = (FramingState::new(cfg), base, None);
            for &(n, v) in headers {
                validate_one_header::<false>(n, v, &mut fr, cfg, true, true, &mut host_val)?;
                total = total.checked_add(n.len()).and_then(|s| s.checked_add(v.len())).and_then(|s| s.checked_add(4)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
                ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
                write_one_hdr_sink(n, v, o)?;
            }
            o.try_extend_from_slice(b"\r\n")?;
            let (cl, te) = fr.finish_framing(1, None)?;
            let hv = host_val.ok_or(Http1EncodeError::Security(SecureError::MissingHost))?;
            finish_req_checks(method, target, hv, cl, te, cfg)
        }) }
    #[doc = "Validates and encodes an outbound HTTP/1.1 response head (with canonical RFC 9110 reason phrase) into `out` in a single pass with atomic rollback on error, returning bytes written."]
    pub fn encode_http1_response_head<S: ByteSink + ?Sized>(status: u16, headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
        ensure!((100..=599).contains(&status), Http1EncodeError::Security(SecureError::Parse(ParseError::Invalid))); ensure!(headers.len() <= cfg.max_headers, Http1EncodeError::Security(SecureError::TooLarge));
        let (reason, prefix) = (canonical_reason(status).as_bytes(), http1_status_prefix(status));
        let base = prefix.len().checked_add(reason.len()).and_then(|n| n.checked_add(4)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        ensure!(base <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
        if out.is_unbounded() { out.reserve(base.saturating_add(headers.len().saturating_mul(48))); }
        write_atomic(out, |o| {
            write_parts_sink(&[prefix.as_slice(), reason, b"\r\n"], base - 2, o)?;
            let (mut fr, mut total, mut host_val) = (FramingState::new_response(cfg), base, None);
            for &(n, v) in headers {
                validate_one_header::<false>(n, v, &mut fr, cfg, false, true, &mut host_val)?;
                total = total.checked_add(n.len()).and_then(|s| s.checked_add(v.len())).and_then(|s| s.checked_add(4)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
                ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
                write_one_hdr_sink(n, v, o)?;
            }
            o.try_extend_from_slice(b"\r\n")?;
            fr.finish_framing(1, Some(status))?; Ok(())
        }) }
    #[doc = "Validates and encodes an outbound HTTP/1.1 request head directly from a [`crate::HeaderMap`] into `out`, returning bytes written."] #[cfg(feature = "alloc")] pub fn encode_http1_request_head_map<S: ByteSink + ?Sized>(method: &[u8], target: &[u8], headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
        validate_method_slice(method, cfg)?; ensure!(headers.len() <= cfg.max_headers, Http1EncodeError::Security(SecureError::TooLarge));
        let total = method.len().checked_add(1).and_then(|n| n.checked_add(target.len())).and_then(|n| n.checked_add(13)).and_then(|n| n.checked_add(headers.wire_bytes())).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
        if let Some((cl, te, Some(hv))) = validate_map_sec_fast(headers, cfg, true, None) {
            finish_req_checks(method, target, hv, cl, te, cfg)?;
            write_http1_head_map(&[method, b" ", target, b" HTTP/1.1\r\n"], total, headers, out)?;
            return Ok(total);
        }
        if let Some(r) = try_encode_map_direct(&[method, b" ", target, b" HTTP/1.1\r\n"], total, headers, cfg, true, out, |fr, hv| { let (cl, te) = fr.finish_framing(1, None)?; finish_req_checks(method, target, hv.ok_or(Http1EncodeError::Security(SecureError::MissingHost))?, cl, te, cfg) }) { return r; }
        encode_http1_request_head_iter::<true, _, _>(method, target, headers.iter(), cfg, headers.may_have_underscore(), out) }
    #[doc = "Validates and encodes an outbound HTTP/1.1 response head directly from a [`crate::HeaderMap`] into `out`, returning bytes written."] #[cfg(feature = "alloc")] pub fn encode_http1_response_head_map<S: ByteSink + ?Sized>(status: u16, headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
        ensure!((100..=599).contains(&status), Http1EncodeError::Security(SecureError::Parse(ParseError::Invalid))); ensure!(headers.len() <= cfg.max_headers, Http1EncodeError::Security(SecureError::TooLarge));
        let (reason, prefix) = (canonical_reason(status).as_bytes(), http1_status_prefix(status));
        let total = prefix.len().checked_add(reason.len()).and_then(|n| n.checked_add(4)).and_then(|n| n.checked_add(headers.wire_bytes())).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
        if validate_map_sec_fast(headers, cfg, false, Some(status)).is_some() {
            write_http1_head_map(&[prefix.as_slice(), reason, b"\r\n"], total, headers, out)?;
            return Ok(total);
        }
        if let Some(r) = try_encode_map_direct(&[prefix.as_slice(), reason, b"\r\n"], total, headers, cfg, false, out, |fr, _| { fr.finish_framing(1, Some(status))?; Ok(()) }) { return r; }
        encode_http1_response_head_iter::<true, _, _>(status, headers.iter(), cfg, headers.may_have_underscore(), out) }
}
