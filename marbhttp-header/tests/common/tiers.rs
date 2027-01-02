use marbhttp_header::{
    range::{self, ByteRangeSpec, RangeError},
    span::{self, diagnostic, Header, RequestN, ResponseN, SecureError, Span},
    uri::{self, ParsedTarget},
};

#[cfg(feature = "simd-tier-override")]
mod tier_override {
    use std::sync::{Mutex, MutexGuard};

    static TIER_LOCK: Mutex<()> = Mutex::new(());

    pub struct TierGuard {
        prev: u8,
        _lock: MutexGuard<'static, ()>,
    }

    impl TierGuard {
        pub fn set(mask: u8) -> Self {
            let lock = TIER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            Self { prev: marbhttp_header::__set_simd_tier_cap(mask), _lock: lock }
        }
    }

    impl Drop for TierGuard {
        fn drop(&mut self) {
            marbhttp_header::__set_simd_tier_cap(self.prev);
        }
    }
}

/// Runs `f(cap)` across every runtime SIMD tier (`cap = 0, 8, 1, 3, 7`: Scalar, SSE2-only, SSE4.2,
/// AVX2, AVX-512) when `simd-tier-override` is enabled, or once with `0xFF` under default features,
/// serialized by `TIER_LOCK`.
pub fn for_each_tier(mut f: impl FnMut(u8)) {
    #[cfg(feature = "simd-tier-override")]
    for cap in [0u8, 8u8, 1u8, 3u8, 7u8] {
        let _g = tier_override::TierGuard::set(cap);
        f(cap);
    }
    #[cfg(not(feature = "simd-tier-override"))]
    f(0xFF);
}

/// Runs `f` across every runtime SIMD tier (`cap = 0, 8, 1, 3, 7`: Scalar, SSE2-only, SSE4.2,
/// AVX2, AVX-512) when `simd-tier-override` is enabled, asserting identical output against the
/// scalar baseline (`cap = 0`).
/// Under default features (single compiled/runtime active tier), runs `f` once on the active tier.
pub fn with_all_tiers<T: PartialEq + core::fmt::Debug>(label: &str, f: impl Fn() -> T) -> T {
    let base = {
        #[cfg(feature = "simd-tier-override")]
        let _g = tier_override::TierGuard::set(0);
        f()
    };
    #[cfg(feature = "simd-tier-override")]
    for cap in [8u8, 1u8, 3u8, 7u8] {
        let _g = tier_override::TierGuard::set(cap);
        assert_eq!(f(), base, "{label}: SIMD tier cap={cap} diverged from scalar baseline");
    }
    #[cfg(not(feature = "simd-tier-override"))]
    let _ = label;
    base
}

/// Genuinely compares `simd_fn` (active SIMD tier under default features, and all explicit tier
/// caps `0, 8, 1, 3, 7` under `simd-tier-override`) against a distinct pure-scalar `scalar_fn`.
pub fn with_all_tiers_vs_scalar<T: PartialEq + core::fmt::Debug>(label: &str, simd_fn: impl Fn() -> T, scalar_fn: impl Fn() -> T) -> T {
    let scalar = scalar_fn();
    #[cfg(feature = "simd-tier-override")]
    for cap in [0u8, 8u8, 1u8, 3u8, 7u8] {
        let _g = tier_override::TierGuard::set(cap);
        assert_eq!(simd_fn(), scalar, "{label}: SIMD tier cap={cap} diverged from scalar reference");
    }
    #[cfg(not(feature = "simd-tier-override"))]
    assert_eq!(simd_fn(), scalar, "{label}: active SIMD tier diverged from scalar reference");
    scalar
}

const MAX_HEAD_TOTAL: usize = 1_048_576;

fn is_val_byte_strict(b: u8) -> bool {
    b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0x80
}

fn scalar_expect_eol(b: &[u8], p: usize) -> Result<usize, span::Error> {
    match *b.get(p).ok_or(span::Error::Incomplete)? {
        b'\n' => Ok(p + 1),
        b'\r' => {
            if *b.get(p + 1).ok_or(span::Error::Incomplete)? == b'\n' {
                Ok(p + 2)
            } else {
                Err(span::Error::Invalid)
            }
        }
        _ => Err(span::Error::Invalid),
    }
}

fn scalar_skip_leading_empty(b: &[u8]) -> Result<usize, span::Error> {
    if b.is_empty() {
        return Err(span::Error::Incomplete);
    }
    if b[0] == b'\r' {
        match b.get(1) {
            Some(&b'\n') => Ok(2),
            Some(_) => Err(span::Error::Invalid),
            None => Err(span::Error::Incomplete),
        }
    } else if b[0] == b'\n' {
        Ok(1)
    } else {
        Ok(0)
    }
}

fn scalar_parse_version(b: &[u8], p: usize) -> Result<(u8, usize), span::Error> {
    let want = b"HTTP/1.";
    for (i, &w) in want.iter().enumerate() {
        if *b.get(p + i).ok_or(span::Error::Incomplete)? != w {
            return Err(span::Error::Invalid);
        }
    }
    match *b.get(p + 7).ok_or(span::Error::Incomplete)? {
        b'0' => Ok((0, p + 8)),
        b'1' => Ok((1, p + 8)),
        _ => Err(span::Error::Invalid),
    }
}

fn scalar_parse_headers_from(head: &[u8], mut p: usize, cap: usize) -> Result<ScalarHdrsRef, span::Error> {
    let mut out = Vec::new();
    loop {
        let b0 = *head.get(p).ok_or(span::Error::Incomplete)?;
        if matches!(b0, b'\r' | b'\n') {
            let end = scalar_expect_eol(head, p)?;
            return Ok((end, out));
        }
        let ns = p;
        while p < head.len() && marbhttp_header_secure::is_tchar_byte(head[p]) {
            p += 1;
        }
        let ne = p;
        let sep = *head.get(p).ok_or(span::Error::Incomplete)?;
        if sep != b':' || ne == ns {
            return Err(span::Error::Invalid);
        }
        p += 1;
        while p < head.len() && matches!(head[p], b' ' | b'\t') {
            p += 1;
        }
        let vs = p;
        let (ve, nx) = loop {
            let c = *head.get(p).ok_or(span::Error::Incomplete)?;
            if matches!(c, b'\r' | b'\n') {
                break (p, scalar_expect_eol(head, p)?);
            }
            if !is_val_byte_strict(c) {
                return Err(span::Error::Invalid);
            }
            p += 1;
        };
        let mut ve_trim = ve;
        while ve_trim > vs && matches!(head[ve_trim - 1], b' ' | b'\t') {
            ve_trim -= 1;
        }
        if out.len() >= cap {
            return Err(span::Error::TooManyHeaders);
        }
        out.push((head[ns..ne].to_vec(), head[vs..ve_trim].to_vec()));
        p = nx;
    }
}

fn cap_incomplete(res: Result<usize, span::Error>, over_cap: bool) -> Result<usize, span::Error> {
    match res {
        Err(span::Error::Incomplete) if over_cap => Err(span::Error::Invalid),
        other => other,
    }
}

pub type ScalarReqRef = (usize, Vec<u8>, Vec<u8>, u8, Vec<(Vec<u8>, Vec<u8>)>);
pub type ScalarRespRef = (usize, u8, u16, Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>);
pub type ScalarHdrsRef = (usize, Vec<(Vec<u8>, Vec<u8>)>);

/// Pure-scalar reference HTTP/1.x request head parser cross-checked against `span::diagnostic`.
pub fn scalar_parse_request_ref(raw: &[u8], cap: usize) -> Result<ScalarReqRef, span::Error> {
    let over = raw.len() > MAX_HEAD_TOTAL;
    let head = &raw[..raw.len().min(MAX_HEAD_TOTAL)];
    let res = (|| {
        let mut p = scalar_skip_leading_empty(head)?;
        let ms = p;
        loop {
            let c = *head.get(p).ok_or(span::Error::Incomplete)?;
            if c == b' ' {
                if p == ms {
                    return Err(span::Error::Invalid);
                }
                break;
            }
            if !marbhttp_header_secure::is_tchar_byte(c) {
                return Err(span::Error::Invalid);
            }
            p += 1;
        }
        let me = p;
        p += 1;
        let ps = p;
        loop {
            let c = *head.get(p).ok_or(span::Error::Incomplete)?;
            if c == b' ' {
                if p == ps {
                    return Err(span::Error::Invalid);
                }
                break;
            }
            if !(33..=126).contains(&c) {
                return Err(span::Error::Invalid);
            }
            p += 1;
        }
        let pe = p;
        p += 1;
        let (ver, vp) = scalar_parse_version(head, p)?;
        let hp = scalar_expect_eol(head, vp)?;
        let (end, hdrs) = scalar_parse_headers_from(head, hp, cap)?;
        Ok((end, head[ms..me].to_vec(), head[ps..pe].to_vec(), ver, hdrs))
    })();
    let res = match res {
        Err(span::Error::Incomplete) if over => Err(span::Error::Invalid),
        other => other,
    };
    let diag = diagnostic::diagnose_request_with_cap(raw, cap);
    match &res {
        Ok(_) | Err(span::Error::Incomplete) => assert_eq!(diag, None, "scalar diagnostic diverged on ok/incomplete request"),
        Err(span::Error::TooManyHeaders) => assert_eq!(diag.map(|d| d.kind), Some(diagnostic::SyntaxErrorKind::TooManyHeaders)),
        Err(span::Error::Invalid) => assert!(diag.is_some(), "scalar diagnostic missed invalid request"),
        Err(_) => unreachable!(),
    }
    res
}

/// Pure-scalar reference HTTP/1.x response head parser cross-checked against `span::diagnostic`.
pub fn scalar_parse_response_ref(raw: &[u8], cap: usize) -> Result<ScalarRespRef, span::Error> {
    let over = raw.len() > MAX_HEAD_TOTAL;
    let head = &raw[..raw.len().min(MAX_HEAD_TOTAL)];
    let res = (|| {
        let p = scalar_skip_leading_empty(head)?;
        let (ver, mut p) = scalar_parse_version(head, p)?;
        if *head.get(p).ok_or(span::Error::Incomplete)? != b' ' {
            return Err(span::Error::Invalid);
        }
        p += 1;
        let mut code = 0u16;
        for i in 0..3 {
            let c = *head.get(p + i).ok_or(span::Error::Incomplete)?;
            if !c.is_ascii_digit() {
                return Err(span::Error::Invalid);
            }
            code = code * 10 + (c - b'0') as u16;
        }
        p += 3;
        let (reason, hp) = if *head.get(p).ok_or(span::Error::Incomplete)? == b' ' {
            p += 1;
            let rs = p;
            loop {
                let c = *head.get(p).ok_or(span::Error::Incomplete)?;
                if matches!(c, b'\r' | b'\n') {
                    break (head[rs..p].to_vec(), scalar_expect_eol(head, p)?);
                }
                if !is_val_byte_strict(c) {
                    return Err(span::Error::Invalid);
                }
                p += 1;
            }
        } else {
            (Vec::new(), scalar_expect_eol(head, p)?)
        };
        let (end, hdrs) = scalar_parse_headers_from(head, hp, cap)?;
        Ok((end, ver, code, reason, hdrs))
    })();
    let res = match res {
        Err(span::Error::Incomplete) if over => Err(span::Error::Invalid),
        other => other,
    };
    let diag = diagnostic::diagnose_response_with_cap(raw, cap);
    match &res {
        Ok(_) | Err(span::Error::Incomplete) => assert_eq!(diag, None, "scalar diagnostic diverged on ok/incomplete response"),
        Err(span::Error::TooManyHeaders) => assert_eq!(diag.map(|d| d.kind), Some(diagnostic::SyntaxErrorKind::TooManyHeaders)),
        Err(span::Error::Invalid) => assert!(diag.is_some(), "scalar diagnostic missed invalid response"),
        Err(_) => unreachable!(),
    }
    res
}

/// Pure-scalar reference standalone header-block parser cross-checked against `span::diagnostic`.
pub fn scalar_parse_headers_ref(raw: &[u8], cap: usize) -> Result<ScalarHdrsRef, span::Error> {
    let over = raw.len() > MAX_HEAD_TOTAL;
    let head = &raw[..raw.len().min(MAX_HEAD_TOTAL)];
    let res = match scalar_parse_headers_from(head, 0, cap) {
        Err(span::Error::Incomplete) if over => Err(span::Error::Invalid),
        other => other,
    };
    let diag = diagnostic::diagnose_headers_with_cap(raw, cap);
    match &res {
        Ok(_) | Err(span::Error::Incomplete) => assert_eq!(diag, None, "scalar diagnostic diverged on ok/incomplete headers"),
        Err(span::Error::TooManyHeaders) => assert_eq!(diag.map(|d| d.kind), Some(diagnostic::SyntaxErrorKind::TooManyHeaders)),
        Err(span::Error::Invalid) => assert!(diag.is_some(), "scalar diagnostic missed invalid headers"),
        Err(_) => unreachable!(),
    }
    let _ = cap_incomplete;
    res
}

/// Compares `span::parse_request::<N>` (active SIMD tier + all override caps) against pure scalar.
pub fn assert_req_simd_vs_scalar<const N: usize>(label: &str, raw: &[u8]) -> Result<ScalarReqRef, span::Error> {
    with_all_tiers_vs_scalar(
        label,
        || {
            let mut req = RequestN::<N>::default();
            span::parse_request(raw, &mut req).map(|n| {
                let hdrs = req.headers_iter(raw).map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
                (n, req.method_slice(raw).to_vec(), req.path_slice(raw).to_vec(), req.version, hdrs)
            })
        },
        || scalar_parse_request_ref(raw, N),
    )
}

/// Compares `span::parse_response::<N>` (active SIMD tier + all override caps) against pure scalar.
pub fn assert_resp_simd_vs_scalar<const N: usize>(label: &str, raw: &[u8]) -> Result<ScalarRespRef, span::Error> {
    with_all_tiers_vs_scalar(
        label,
        || {
            let mut resp = ResponseN::<N>::default();
            span::parse_response(raw, &mut resp).map(|n| {
                let hdrs = resp.headers_iter(raw).map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
                (n, resp.version, resp.code, resp.reason_slice(raw).to_vec(), hdrs)
            })
        },
        || scalar_parse_response_ref(raw, N),
    )
}

/// Compares `span::parse_headers` (active SIMD tier + all override caps) against pure scalar.
pub fn assert_headers_simd_vs_scalar<const N: usize>(label: &str, raw: &[u8]) -> Result<ScalarHdrsRef, span::Error> {
    with_all_tiers_vs_scalar(
        label,
        || {
            let mut hdrs = [Header::default(); N];
            span::parse_headers(raw, &mut hdrs).map(|(n, cnt)| {
                let list = hdrs[..cnt].iter().map(|h| (h.name.as_slice(raw).to_vec(), h.value.as_slice(raw).to_vec())).collect();
                (n, list)
            })
        },
        || scalar_parse_headers_ref(raw, N),
    )
}

/// Compares SIMD `marbhttp_header::uri::parse_target_with_browser` against pure-scalar
/// `marbhttp_header_secure::uri::parse_target_with_browser`.
pub fn assert_uri_simd_vs_scalar(label: &str, raw: &[u8], sp: Span, allow_browser: bool) -> Result<ParsedTarget, SecureError> {
    with_all_tiers_vs_scalar(label, || uri::parse_target_with_browser(raw, sp, allow_browser), || marbhttp_header_secure::uri::parse_target_with_browser(raw, sp, allow_browser))
}

/// Compares SIMD `marbhttp_header::range::parse_byte_ranges_into` against pure-scalar
/// `marbhttp_header_secure::range::parse_byte_ranges_into`.
pub fn assert_range_simd_vs_scalar(label: &str, input: &[u8], cap: usize) -> Result<Vec<ByteRangeSpec>, RangeError> {
    with_all_tiers_vs_scalar(
        label,
        || {
            let mut out = vec![ByteRangeSpec::From(0); cap];
            range::parse_byte_ranges_into(input, &mut out).map(|n| out[..n].to_vec())
        },
        || {
            let mut out = vec![ByteRangeSpec::From(0); cap];
            marbhttp_header_secure::range::parse_byte_ranges_into(input, &mut out).map(|n| out[..n].to_vec())
        },
    )
}
