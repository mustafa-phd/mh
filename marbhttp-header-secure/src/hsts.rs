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
    _swar::{write_u64_sink, write_u64_slice},
    bail_if, compact_items, doc_enum, ensure, eq_ascii_ci_fast, impl_error_display, is_ctl_byte, scan_quoted_checked, scan_tchar_end, skip_ows, walk_quoted_chunks, ByteSink, SinkOverflow,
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
        #[doc = "Formats this HSTS header value into `dst` without allocation, returning `None` if `dst` is too small."]
        #[inline] pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> {
            const PFX: &[u8] = b"max-age=";
            const ISD: &[u8] = b"; includeSubDomains";
            const PRE: &[u8] = b"; preload";
            dst.get_mut(..PFX.len())?.copy_from_slice(PFX);
            let mut pos = PFX.len();
            pos += write_u64_slice(self.max_age, &mut dst[pos..])?;
            if self.include_sub_domains { dst.get_mut(pos..pos + ISD.len())?.copy_from_slice(ISD); pos += ISD.len(); }
            if self.preload { dst.get_mut(pos..pos + PRE.len())?.copy_from_slice(PRE); pos += PRE.len(); }
            Some(pos)
        }
        #[doc = "Encodes this HSTS header value into `out` atomically (truncating `out` on overflow)."]
        #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
            let start = out.len();
            let res: Result<(), SinkOverflow> = (|| {
                out.try_extend_from_slice(b"max-age=")?;
                write_u64_sink(self.max_age, out)?;
                if self.include_sub_domains { out.try_extend_from_slice(b"; includeSubDomains")?; }
                if self.preload { out.try_extend_from_slice(b"; preload")?; }
                Ok(())
            })();
            if res.is_err() { out.truncate(start); return Err(SinkOverflow); }
            Ok(out.len() - start)
        }
    }

    impl fmt::Display for StrictTransportSecurity {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let mut buf = [0u8; 64];
            let n = self.format_into(&mut buf).ok_or(fmt::Error)?;
            f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?)
        }
    }

    #[inline] fn parse_u64_strict(b: &[u8]) -> Result<u64, HstsError> {
        ensure!(!b.is_empty(), HstsError::InvalidMaxAge);
        let mut v = 0u64;
        for &c in b {
            let d = c.wrapping_sub(b'0');
            ensure!(d <= 9, HstsError::InvalidMaxAge);
            v = v.checked_mul(10).and_then(|x| x.checked_add(d as u64)).ok_or(HstsError::InvalidMaxAge)?;
        }
        Ok(v)
    }

    #[inline] fn parse_quoted_max_age(raw: &[u8]) -> Result<u64, HstsError> {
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
            let val: Option<(&[u8], bool)> = if i < len && input[i] == b'=' {
                i = skip_ows(input, i + 1);
                ensure!(i < len, HstsError::InvalidSyntax);
                if input[i] == b'"' {
                    let (inner, next, _) = scan_quoted_checked(input, i + 1, is_ctl_byte, HstsError::InvalidSyntax, HstsError::InvalidSyntax)?;
                    i = next;
                    Some((inner, true))
                } else {
                    let vs = i;
                    i = scan_tchar_end(input, i);
                    ensure!(i > vs, HstsError::InvalidSyntax);
                    Some((&input[vs..i], false))
                }
            } else {
                None
            };
            i = skip_ows(input, i);
            if i < len {
                ensure!(input[i] == b';', HstsError::InvalidSyntax);
                i += 1;
            }
            if eq_ascii_ci_fast(name, b"max-age") {
                bail_if!(max_age.is_some(), HstsError::DuplicateDirective);
                let (raw, quoted) = val.ok_or(HstsError::InvalidMaxAge)?;
                max_age = Some(if quoted { parse_quoted_max_age(raw)? } else { parse_u64_strict(raw)? });
            } else if eq_ascii_ci_fast(name, b"includesubdomains") {
                bail_if!(include_sub_domains, HstsError::DuplicateDirective);
                bail_if!(val.is_some(), HstsError::InvalidSyntax);
                include_sub_domains = true;
            } else if eq_ascii_ci_fast(name, b"preload") {
                bail_if!(preload, HstsError::DuplicateDirective);
                bail_if!(val.is_some(), HstsError::InvalidSyntax);
                preload = true;
            }
        }
        let max_age = max_age.ok_or(HstsError::MissingMaxAge)?;
        Ok(StrictTransportSecurity { max_age, include_sub_domains, preload })
    }
}
