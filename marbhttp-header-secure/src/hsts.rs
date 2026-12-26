//! Zero-allocation RFC 6797 `Strict-Transport-Security` (HSTS) parser and encoder.
//!
//! # Examples
//! ```
//! use marbhttp_header_secure::{StrictTransportSecurity, parse_hsts};
//! let hsts = parse_hsts(b"max-age=31536000; includeSubDomains; preload").unwrap();
//! assert_eq!((hsts.max_age, hsts.include_sub_domains, hsts.preload), (31_536_000, true, true));
//! let mut buf = [0u8; 64];
//! let n = hsts.format_into(&mut buf).unwrap();
//! assert_eq!(&buf[..n], b"max-age=31536000; includeSubDomains; preload");
//! ```

use crate::{
    bail_if, compact_items, doc_enum, ensure, eq_ascii_4, eq_ascii_7, eq_ascii_8, impl_error_display, is_ctl_byte, parse_u64_decimal, scan_quoted_checked, scan_tchar_end, skip_ows, walk_quoted_chunks, ByteSink,
    SinkOverflow, TE_TOKEN_CHARS_STATIC,
};
use core::fmt;

compact_items! {
    doc_enum! {
        #[doc = "Errors returned when parsing an RFC 6797 `Strict-Transport-Security` header value."]
        #[non_exhaustive]
        #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
        pub enum HstsError {
            InvalidSyntax => "invalid Strict-Transport-Security syntax";
            MissingMaxAge => "missing required max-age directive";
            DuplicateDirective => "duplicate Strict-Transport-Security directive";
            InvalidMaxAge => "invalid Strict-Transport-Security max-age value";
        }
    }
    impl_error_display!(HstsError {
        InvalidSyntax => "invalid Strict-Transport-Security syntax",
        MissingMaxAge => "missing required max-age directive",
        DuplicateDirective => "duplicate Strict-Transport-Security directive",
        InvalidMaxAge => "invalid Strict-Transport-Security max-age value",
    });

    #[doc = "Parsed RFC 6797 `Strict-Transport-Security` header value."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub struct StrictTransportSecurity {
        #[doc = "Required `max-age` delta-seconds directive."]
        pub max_age: u64,
        #[doc = "Whether the `includeSubDomains` flag directive is present."]
        pub include_sub_domains: bool,
        #[doc = "Whether the `preload` flag directive is present."]
        pub preload: bool,
    }

    impl StrictTransportSecurity {
        #[doc = "Creates a new `StrictTransportSecurity` value with `max_age` seconds and both flags disabled."]
        #[inline(always)] pub const fn new(max_age: u64) -> Self { Self { max_age, include_sub_domains: false, preload: false } }
        #[doc = "Consuming builder setter for `includeSubDomains`."]
        #[inline(always)] pub const fn with_include_sub_domains(mut self, value: bool) -> Self { self.include_sub_domains = value; self }
        #[doc = "Consuming builder setter for `preload`."]
        #[inline(always)] pub const fn with_preload(mut self, value: bool) -> Self { self.preload = value; self }
        #[doc = "Parses an RFC 6797 `Strict-Transport-Security` header value."]
        #[inline] pub fn parse(input: &[u8]) -> Result<Self, HstsError> { parse_hsts(input) }
        #[inline(always)] const fn encoded_len(&self) -> usize {
            8 + crate::_swar::u64_dec_len(self.max_age) as usize + if self.include_sub_domains { 19 } else { 0 } + if self.preload { 9 } else { 0 }
        }
        #[inline(always)] fn write_into_slice(&self, dst: &mut [u8]) -> Option<usize> {
            let n = self.encoded_len();
            let dst = dst.get_mut(..n)?;
            dst[..8].copy_from_slice(b"max-age=");
            let mut pos = 8 + crate::_swar::write_u64_slice(self.max_age, &mut dst[8..])?;
            if self.include_sub_domains { dst[pos..pos + 19].copy_from_slice(b"; includeSubDomains"); pos += 19; }
            if self.preload { dst[pos..pos + 9].copy_from_slice(b"; preload"); pos += 9; }
            Some(pos)
        }
        #[doc = "Formats this HSTS header value into `dst` without allocation, returning `None` if `dst` is too small."]
        #[inline] pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> { self.write_into_slice(dst) }
        #[doc = "Encodes this HSTS header value into `out` atomically (truncating `out` on overflow)."]
        #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
            let n = self.encoded_len();
            if let Some(dst) = out.try_claim_slice(n) { return self.write_into_slice(dst).ok_or(SinkOverflow); }
            let mut buf = [0u8; 64];
            let written = self.write_into_slice(&mut buf).ok_or(SinkOverflow)?;
            out.try_extend_from_slice(&buf[..written])?;
            Ok(written)
        }
    }

    impl fmt::Display for StrictTransportSecurity {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let mut buf = [0u8; 64];
            let n = self.format_into(&mut buf).ok_or(fmt::Error)?;
            f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?)
        }
    }

    #[inline(always)] fn is_max_age_name(name: &[u8]) -> bool { name.len() == 7 && name[3] == b'-' && eq_ascii_4(name, 0, b"max-") && eq_ascii_4(name, 3, b"-age") }
    #[inline(always)] fn is_include_subdomains_name(name: &[u8]) -> bool { name.len() == 17 && eq_ascii_8(name, 0, b"includes") && eq_ascii_8(name, 8, b"ubdomain") && (name[16] | 0x20) == b's' }
    #[inline] fn parse_u64_strict(b: &[u8]) -> Result<u64, HstsError> { parse_u64_decimal(b, HstsError::InvalidMaxAge, HstsError::InvalidMaxAge) }

    #[cold] #[inline(never)] fn parse_quoted_max_age(raw: &[u8]) -> Result<u64, HstsError> {
        let (mut v, mut any) = (0u64, false);
        walk_quoted_chunks(raw, is_ctl_byte, HstsError::InvalidSyntax, HstsError::InvalidSyntax, |chunk| {
            for &c in chunk {
                let d = c.wrapping_sub(b'0');
                ensure!(d <= 9, HstsError::InvalidMaxAge);
                v = v.checked_mul(10).and_then(|x| x.checked_add(d as u64)).ok_or(HstsError::InvalidMaxAge)?;
                any = true;
            }
            Ok(())
        })?;
        ensure!(any, HstsError::InvalidMaxAge);
        Ok(v)
    }

    #[inline(always)] fn parse_unquoted_max_age(input: &[u8], i: &mut usize, dup: bool) -> Result<u64, HstsError> {
        let (len, vs) = (input.len(), *i);
        let mut v = 0u64;
        while *i < len {
            let d = input[*i].wrapping_sub(b'0');
            if d > 9 { break; }
            if *i - vs < 19 { v = v * 10 + d as u64; }
            *i += 1;
        }
        let digit_end = *i;
        let mut all_digits = true;
        if *i < len && TE_TOKEN_CHARS_STATIC[input[*i] as usize] {
            all_digits = false;
            *i = scan_tchar_end(input, *i + 1);
        }
        ensure!(*i > vs, HstsError::InvalidSyntax);
        *i = skip_ows(input, *i);
        if *i < len {
            ensure!(input[*i] == b';', HstsError::InvalidSyntax);
            *i += 1;
        }
        bail_if!(dup, HstsError::DuplicateDirective);
        ensure!(all_digits, HstsError::InvalidMaxAge);
        if digit_end - vs <= 19 { Ok(v) } else { parse_u64_strict(&input[vs..digit_end]) }
    }

    #[inline] fn skip_directive_val_and_delim(input: &[u8], i: &mut usize) -> Result<bool, HstsError> {
        let len = input.len();
        let has_val = if *i < len && input[*i] == b'=' {
            *i = skip_ows(input, *i + 1);
            ensure!(*i < len, HstsError::InvalidSyntax);
            if input[*i] == b'"' {
                let (_, next, _) = scan_quoted_checked(input, *i + 1, is_ctl_byte, HstsError::InvalidSyntax, HstsError::InvalidSyntax)?;
                *i = next;
            } else {
                let vs = *i;
                *i = scan_tchar_end(input, *i);
                ensure!(*i > vs, HstsError::InvalidSyntax);
            }
            true
        } else {
            false
        };
        *i = skip_ows(input, *i);
        if *i < len {
            ensure!(input[*i] == b';', HstsError::InvalidSyntax);
            *i += 1;
        }
        Ok(has_val)
    }

    #[doc = "Parses an RFC 6797 `Strict-Transport-Security` header value in O(N) time and O(1) stack space."]
    pub fn parse_hsts(input: &[u8]) -> Result<StrictTransportSecurity, HstsError> {
        let (len, mut i) = (input.len(), 0usize);
        let (mut max_age, mut include_sub_domains, mut preload) = (None::<u64>, false, false);
        while i < len {
            i = skip_ows(input, i);
            if i >= len { break; }
            if input[i] == b';' { i += 1; continue; }
            let ns = i;
            i = scan_tchar_end(input, i);
            ensure!(i > ns, HstsError::InvalidSyntax);
            let name = &input[ns..i];
            i = skip_ows(input, i);
            match (name.len(), name[0] | 0x20) {
                (7, b'm') if is_max_age_name(name) => {
                    if i < len && input[i] == b'=' {
                        i = skip_ows(input, i + 1);
                        ensure!(i < len, HstsError::InvalidSyntax);
                        if input[i] == b'"' {
                            let (inner, next, _) = scan_quoted_checked(input, i + 1, is_ctl_byte, HstsError::InvalidSyntax, HstsError::InvalidSyntax)?;
                            i = skip_ows(input, next);
                            if i < len { ensure!(input[i] == b';', HstsError::InvalidSyntax); i += 1; }
                            bail_if!(max_age.is_some(), HstsError::DuplicateDirective);
                            max_age = Some(parse_quoted_max_age(inner)?);
                        } else {
                            max_age = Some(parse_unquoted_max_age(input, &mut i, max_age.is_some())?);
                        }
                    } else {
                        if i < len { ensure!(input[i] == b';', HstsError::InvalidSyntax); }
                        bail_if!(max_age.is_some(), HstsError::DuplicateDirective);
                        return Err(HstsError::InvalidMaxAge);
                    }
                }
                (17, b'i') if is_include_subdomains_name(name) => {
                    let has_val = skip_directive_val_and_delim(input, &mut i)?;
                    bail_if!(include_sub_domains, HstsError::DuplicateDirective);
                    bail_if!(has_val, HstsError::InvalidSyntax);
                    include_sub_domains = true;
                }
                (7, b'p') if eq_ascii_7(name, b"prel", b"load") => {
                    let has_val = skip_directive_val_and_delim(input, &mut i)?;
                    bail_if!(preload, HstsError::DuplicateDirective);
                    bail_if!(has_val, HstsError::InvalidSyntax);
                    preload = true;
                }
                _ => {
                    let _ = skip_directive_val_and_delim(input, &mut i)?;
                }
            }
        }
        let max_age = max_age.ok_or(HstsError::MissingMaxAge)?;
        Ok(StrictTransportSecurity { max_age, include_sub_domains, preload })
    }
}
