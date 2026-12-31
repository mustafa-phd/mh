//! Zero-copy, `no_std`, allocation-free W3C `Server-Timing` and `Timing-Allow-Origin` header parsers and [`ByteSink`] encoders.
//!
//! Implements the W3C Server Timing (`Server-Timing`) and W3C Resource Timing (`Timing-Allow-Origin`)
//! specifications without heap allocation.
//!
//! ```
//! use marbhttp_header_secure::server_timing::{
//!     encode_server_timing, parse_server_timing, ServerTiming, ServerTimingMetric, TimingAllowOrigin,
//! };
//! use marbhttp_header_secure::SliceSink;
//!
//! let mut it = parse_server_timing(b"db;dur=53, app;dur=47.2;desc=\"App Logic\", miss");
//! let m0 = it.next().unwrap().unwrap();
//! assert_eq!((m0.name, m0.dur, m0.dur_micros()), (b"db".as_slice(), Some(b"53".as_slice()), Some(53_000)));
//! let m1 = it.next().unwrap().unwrap();
//! assert_eq!((m1.name, m1.dur, m1.desc), (b"app".as_slice(), Some(b"47.2".as_slice()), Some(b"App Logic".as_slice())));
//! let m2 = it.next().unwrap().unwrap();
//! assert_eq!((m2.name, m2.dur, m2.desc), (b"miss".as_slice(), None, None));
//!
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! encode_server_timing(&[ServerTimingMetric::new(b"cache").with_dur(b"1.5").with_desc(b"edge hit")], &mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"cache;dur=1.5;desc=\"edge hit\"");
//!
//! let tao = TimingAllowOrigin::parse(b"https://example.com, https://cdn.example.com").unwrap();
//! assert!(tao.allows(b"https://example.com"));
//! assert!(!tao.allows(b"https://evil.example"));
//! ```

use crate::{
    cors::parse_origin, doc_err_enum, ensure, eq_ascii_ci_fast, is_ctl_byte, is_tchar, scan_quoted_checked, sink::write_atomic, skip_ows, split_byte_swar, trim_ows, write_quoted_escaped, write_raw_quoted, ByteSink,
    TypedHeader, TypedHeaderName,
};

doc_err_enum! {
    /// Error returned when parsing or encoding `Server-Timing` or `Timing-Allow-Origin` headers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum ServerTimingError {
        Empty => "Header value was empty.", "empty Server-Timing or Timing-Allow-Origin header";
        InvalidName => "Metric name was empty or violated RFC 9110 `token` syntax.", "invalid Server-Timing metric name";
        InvalidParam => "Metric parameter violated W3C Server-Timing syntax.", "invalid Server-Timing parameter";
        InvalidDuration => "`dur` parameter was not a valid non-negative decimal number.", "invalid Server-Timing duration";
        InvalidOrigin => "`Timing-Allow-Origin` entry was neither `*` nor a valid Fetch origin.", "invalid Timing-Allow-Origin entry";
        Overflow => "Destination [`ByteSink`] overflowed.", "Server-Timing sink overflow";
    }
}

crate::impl_from_sink_overflow!(ServerTimingError => Overflow);

/// Returns `true` if `s` is a valid non-negative decimal duration (`1*DIGIT [ "." 1*DIGIT ]`).
#[inline]
pub fn is_valid_duration(s: &[u8]) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut i = 0usize;
    let mut int_digits = 0usize;
    while i < s.len() && s[i].is_ascii_digit() {
        int_digits += 1;
        i += 1;
    }
    if int_digits == 0 {
        return false;
    }
    if i == s.len() {
        return true;
    }
    if s[i] != b'.' {
        return false;
    }
    i += 1;
    let mut frac_digits = 0usize;
    while i < s.len() && s[i].is_ascii_digit() {
        frac_digits += 1;
        i += 1;
    }
    frac_digits > 0 && i == s.len()
}

/// Converts a validated decimal millisecond slice (e.g. `b"47.25"`) into integer microseconds (`47_250`), rounding down sub-microsecond digits.
#[inline]
pub fn parse_duration_micros(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut ms: u64 = 0;
    let mut i = 0usize;
    while i < s.len() {
        let d = s[i].wrapping_sub(b'0');
        if d <= 9 {
            ms = ms.checked_mul(10)?.checked_add(u64::from(d))?;
            i += 1;
        } else {
            break;
        }
    }
    if i == 0 {
        return None;
    }
    let mut micros = ms.checked_mul(1000)?;
    if i == s.len() {
        return Some(micros);
    }
    if s[i] != b'.' {
        return None;
    }
    i += 1;
    let frac_start = i;
    let mut scale = 100u64;
    while i < s.len() {
        let d = s[i].wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        if scale > 0 {
            micros = micros.checked_add(u64::from(d) * scale)?;
            scale /= 10;
        }
        i += 1;
    }
    if i == frac_start {
        return None;
    }
    Some(micros)
}

/// Zero-copy W3C `Server-Timing` metric (`metric-name *( ";" metric-param )`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServerTimingMetric<'a> {
    /// Metric name token (e.g. `b"db"`, `b"cache"`).
    pub name: &'a [u8],
    /// Optional `dur` parameter raw decimal milliseconds slice (e.g. `b"47.2"`).
    pub dur: Option<&'a [u8]>,
    /// Optional `desc` parameter slice (outer quotes stripped if quoted on the wire).
    pub desc: Option<&'a [u8]>,
    /// `true` when `desc` was wire-encoded as a quoted-string.
    pub desc_quoted: bool,
}

impl<'a> ServerTimingMetric<'a> {
    /// Creates a new [`ServerTimingMetric`] with `name` and no parameters.
    #[inline(always)]
    pub const fn new(name: &'a [u8]) -> Self {
        Self { name, dur: None, desc: None, desc_quoted: false }
    }

    /// Sets the `dur` parameter (decimal milliseconds slice, e.g. `b"12.5"`).
    #[inline(always)]
    pub const fn with_dur(mut self, dur: &'a [u8]) -> Self {
        self.dur = Some(dur);
        self
    }

    /// Sets the `desc` parameter (automatically quoted on encode if not a bare `token`).
    #[inline(always)]
    pub const fn with_desc(mut self, desc: &'a [u8]) -> Self {
        self.desc = Some(desc);
        self.desc_quoted = false;
        self
    }

    /// Returns `dur` parsed into integer microseconds, or `None` if absent or overflowing `u64`.
    #[inline]
    pub fn dur_micros(&self) -> Option<u64> {
        self.dur.and_then(parse_duration_micros)
    }

    #[inline]
    fn validate_head(&self) -> Result<(), ServerTimingError> {
        ensure!(!self.name.is_empty() && is_tchar(self.name), ServerTimingError::InvalidName);
        if let Some(d) = self.dur {
            ensure!(is_valid_duration(d), ServerTimingError::InvalidDuration);
        }
        Ok(())
    }

    #[inline]
    fn write_validated(&self, s: &mut dyn ByteSink) -> Result<(), ServerTimingError> {
        s.try_extend_from_slice(self.name)?;
        if let Some(d) = self.dur {
            s.try_extend_from_slice(b";dur=")?;
            s.try_extend_from_slice(d)?;
        }
        if let Some(desc) = self.desc {
            s.try_extend_from_slice(b";desc=")?;
            if !desc.is_empty() && is_tchar(desc) && !self.desc_quoted {
                s.try_extend_from_slice(desc)?;
            } else if self.desc_quoted {
                write_raw_quoted(desc, is_ctl_byte, ServerTimingError::InvalidParam, ServerTimingError::InvalidParam, s)?;
            } else {
                write_quoted_escaped(desc, is_ctl_byte, ServerTimingError::InvalidParam, s)?;
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, ServerTimingError> {
        if out.is_unbounded() {
            let est = self.name.len().saturating_add(self.dur.map_or(0, |d| d.len() + 5)).saturating_add(self.desc.map_or(0, |d| d.len() + 8));
            out.reserve(est);
        }
        write_atomic(out, |s| {
            let mut st = crate::sink::StageSink::<256>::new(s);
            self.write_validated(&mut st)?;
            st.finish()?;
            Ok(())
        })
    }

    /// Validates and transactionally encodes this [`ServerTimingMetric`] into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ServerTimingError> {
        self.validate_head()?;
        if self.desc.is_none() {
            let dur_extra = match self.dur {
                Some(d) => 5usize.checked_add(d.len()).ok_or(ServerTimingError::Overflow)?,
                None => 0,
            };
            let total = self.name.len().checked_add(dur_extra).ok_or(ServerTimingError::Overflow)?;
            if !out.claim_is_zero_fill()
                && let Some(dst) = out.try_claim_slice(total)
            {
                dst[..self.name.len()].copy_from_slice(self.name);
                if let Some(d) = self.dur {
                    let off = self.name.len();
                    dst[off..off + 5].copy_from_slice(b";dur=");
                    dst[off + 5..].copy_from_slice(d);
                }
                return Ok(total);
            }
            if total <= 128 {
                let mut stage = [0u8; 128];
                stage[..self.name.len()].copy_from_slice(self.name);
                if let Some(d) = self.dur {
                    let off = self.name.len();
                    stage[off..off + 5].copy_from_slice(b";dur=");
                    stage[off + 5..total].copy_from_slice(d);
                }
                out.try_extend_from_slice(&stage[..total])?;
                return Ok(total);
            }
        }
        self.encode_dyn(&mut crate::sink::DynSinkRef(out))
    }
}

fn scan_metric<'a>(s: &'a [u8], mut i: usize) -> Result<(ServerTimingMetric<'a>, usize), ServerTimingError> {
    let len = s.len();
    let name_start = i;
    i = crate::scan_tchar_end(s, i);
    ensure!(i > name_start, ServerTimingError::InvalidName);
    let name = &s[name_start..i];
    let mut dur: Option<&'a [u8]> = None;
    let mut desc: Option<&'a [u8]> = None;
    let mut desc_quoted = false;
    loop {
        i = skip_ows(s, i);
        if i >= len || s[i] == b',' {
            break;
        }
        ensure!(s[i] == b';', ServerTimingError::InvalidParam);
        i = skip_ows(s, i + 1);
        let pk_start = i;
        i = crate::scan_tchar_end(s, i);
        ensure!(i > pk_start, ServerTimingError::InvalidParam);
        let pk = &s[pk_start..i];
        i = skip_ows(s, i);
        ensure!(i < len && s[i] == b'=', ServerTimingError::InvalidParam);
        i = skip_ows(s, i + 1);
        ensure!(i < len, ServerTimingError::InvalidParam);
        let (pv, quoted) = if s[i] == b'"' {
            let (inner, next, _) = scan_quoted_checked(s, i + 1, is_ctl_byte, ServerTimingError::InvalidParam, ServerTimingError::InvalidParam)?;
            i = next;
            (inner, true)
        } else {
            let pv_start = i;
            i = crate::scan_tchar_end(s, i);
            ensure!(i > pv_start, ServerTimingError::InvalidParam);
            (&s[pv_start..i], false)
        };
        if eq_ascii_ci_fast(pk, b"dur") {
            if dur.is_none() {
                ensure!(is_valid_duration(pv), ServerTimingError::InvalidDuration);
                dur = Some(pv);
            }
        } else if eq_ascii_ci_fast(pk, b"desc") && desc.is_none() {
            desc = Some(pv);
            desc_quoted = quoted;
        }
    }
    Ok((ServerTimingMetric { name, dur, desc, desc_quoted }, i))
}

/// Zero-copy streaming iterator over W3C `Server-Timing` metrics.
#[derive(Clone, Debug)]
pub struct ServerTimingIter<'a> {
    raw: &'a [u8],
    pos: usize,
    started: bool,
    done: bool,
}

impl<'a> Iterator for ServerTimingIter<'a> {
    type Item = Result<ServerTimingMetric<'a>, ServerTimingError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let s = self.raw;
        let len = s.len();
        let mut i = self.pos;
        while i < len && matches!(s[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        if i >= len {
            self.done = true;
            return if !self.started { Some(Err(ServerTimingError::Empty)) } else { None };
        }
        self.started = true;
        match scan_metric(s, i) {
            Ok((metric, next)) => {
                if next < len {
                    if s[next] != b',' {
                        self.done = true;
                        return Some(Err(ServerTimingError::InvalidParam));
                    }
                    self.pos = next + 1;
                } else {
                    self.pos = len;
                    self.done = true;
                }
                Some(Ok(metric))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl core::iter::FusedIterator for ServerTimingIter<'_> {}

/// Parses a W3C `Server-Timing` header value into a zero-copy [`ServerTimingIter`].
#[inline(always)]
pub const fn parse_server_timing(input: &[u8]) -> ServerTimingIter<'_> {
    ServerTimingIter { raw: input, pos: 0, started: false, done: false }
}

#[inline(never)]
fn encode_server_timing_dyn(metrics: &[ServerTimingMetric<'_>], out: &mut dyn ByteSink) -> Result<usize, ServerTimingError> {
    ensure!(!metrics.is_empty(), ServerTimingError::Empty);
    if out.is_unbounded() {
        let est: usize = metrics.iter().map(|m| m.name.len() + m.dur.map_or(0, |d| d.len() + 5) + m.desc.map_or(0, |d| d.len() + 8) + 2).sum();
        out.reserve(est);
    }
    write_atomic(out, |s| {
        let mut st = crate::sink::StageSink::<256>::new(s);
        for (idx, m) in metrics.iter().enumerate() {
            m.validate_head()?;
            if idx > 0 {
                st.try_extend_from_slice(b", ")?;
            }
            m.write_validated(&mut st)?;
        }
        st.finish()?;
        Ok(())
    })
}

/// Validates and transactionally encodes a slice of [`ServerTimingMetric`] items into `out`.
#[inline]
pub fn encode_server_timing<S: ByteSink + ?Sized>(metrics: &[ServerTimingMetric<'_>], out: &mut S) -> Result<usize, ServerTimingError> {
    encode_server_timing_dyn(metrics, &mut crate::sink::DynSinkRef(out))
}

/// Zero-copy validated W3C `Server-Timing` header wrapper implementing [`TypedHeader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServerTiming<'a> {
    raw: &'a [u8],
    count: usize,
}

impl<'a> ServerTiming<'a> {
    /// Validates a complete `Server-Timing` header value in a single zero-allocation pass.
    pub fn parse(input: &'a [u8]) -> Result<Self, ServerTimingError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), ServerTimingError::Empty);
        let mut count = 0usize;
        for res in parse_server_timing(s) {
            let _ = res?;
            count += 1;
        }
        ensure!(count > 0, ServerTimingError::Empty);
        Ok(Self { raw: s, count })
    }

    /// Returns the number of metrics in this header.
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if this header contains zero metrics.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the validated raw header bytes.
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns a zero-copy iterator over all validated [`ServerTimingMetric`] entries.
    #[inline(always)]
    pub const fn iter(&self) -> ServerTimingIter<'a> {
        parse_server_timing(self.raw)
    }

    /// Looks up the first metric matching `name` (exact case-sensitive match per W3C Server Timing).
    #[inline]
    pub fn get(&self, name: &[u8]) -> Option<ServerTimingMetric<'a>> {
        self.iter().flatten().find(|m| m.name == name)
    }

    /// Transactionally encodes this validated `Server-Timing` header into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ServerTimingError> {
        write_atomic(out, |s| Ok(s.try_extend_from_slice(self.raw)?))
    }
}

impl<'a> TypedHeader<'a> for ServerTiming<'a> {
    type DecodeError = ServerTimingError;
    type EncodeError = ServerTimingError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"server-timing");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

/// Zero-copy iterator over validated origins in a [`TimingAllowOrigin`] header.
#[derive(Clone, Debug)]
pub struct TimingAllowOriginIter<'a> {
    rem: &'a [u8],
}

impl<'a> Iterator for TimingAllowOriginIter<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rem.is_empty() {
                return None;
            }
            let (seg, rest) = split_byte_swar(self.rem, b',');
            self.rem = rest.unwrap_or(b"");
            let tok = trim_ows(seg);
            if !tok.is_empty() {
                return Some(tok);
            }
        }
    }
}

impl core::iter::FusedIterator for TimingAllowOriginIter<'_> {}

/// Zero-copy validated W3C Resource Timing `Timing-Allow-Origin` header implementing [`TypedHeader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimingAllowOrigin<'a> {
    /// Wildcard `*` allowing timing exposure to all origins.
    Any,
    /// Comma-separated list of validated Fetch origins (`scheme://host[:port]` or `null`).
    Origins(&'a [u8]),
}

impl<'a> TimingAllowOrigin<'a> {
    /// Parses and validates a W3C `Timing-Allow-Origin` header value.
    pub fn parse(input: &'a [u8]) -> Result<Self, ServerTimingError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), ServerTimingError::Empty);
        let mut count = 0usize;
        let mut has_star = false;
        let mut rem = s;
        loop {
            let (seg, rest) = split_byte_swar(rem, b',');
            let tok = trim_ows(seg);
            ensure!(!tok.is_empty(), ServerTimingError::InvalidOrigin);
            if tok == b"*" {
                has_star = true;
            } else {
                parse_origin(tok).map_err(|_| ServerTimingError::InvalidOrigin)?;
            }
            count += 1;
            match rest {
                Some(r) => rem = r,
                None => break,
            }
        }
        ensure!(count > 0, ServerTimingError::Empty);
        if has_star {
            Ok(Self::Any)
        } else {
            Ok(Self::Origins(s))
        }
    }

    /// Returns `true` if `origin` is permitted by this `Timing-Allow-Origin` policy.
    #[inline]
    pub fn allows(&self, origin: &[u8]) -> bool {
        match *self {
            Self::Any => true,
            Self::Origins(_) => self.iter().any(|o| o == origin),
        }
    }

    /// Returns an iterator over the allowed origin entries (`b"*"` for [`Self::Any`]).
    #[inline(always)]
    pub const fn iter(&self) -> TimingAllowOriginIter<'a> {
        match *self {
            Self::Any => TimingAllowOriginIter { rem: b"*" },
            Self::Origins(raw) => TimingAllowOriginIter { rem: raw },
        }
    }

    /// Transactionally encodes this `Timing-Allow-Origin` header into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ServerTimingError> {
        let wire = match *self {
            Self::Any => b"*".as_slice(),
            Self::Origins(raw) => raw,
        };
        write_atomic(out, |s| Ok(s.try_extend_from_slice(wire)?))
    }
}

impl<'a> TypedHeader<'a> for TimingAllowOrigin<'a> {
    type DecodeError = ServerTimingError;
    type EncodeError = ServerTimingError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"timing-allow-origin");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

#[inline(never)]
fn encode_timing_allow_origin_dyn(origins: &[&[u8]], out: &mut dyn ByteSink) -> Result<usize, ServerTimingError> {
    ensure!(!origins.is_empty(), ServerTimingError::Empty);
    if out.is_unbounded() {
        let est: usize = origins.iter().map(|o| o.len() + 2).sum();
        out.reserve(est);
    }
    write_atomic(out, |s| {
        for (i, &orig) in origins.iter().enumerate() {
            if orig != b"*" {
                parse_origin(orig).map_err(|_| ServerTimingError::InvalidOrigin)?;
            }
            if i > 0 {
                s.try_extend_from_slice(b", ")?;
            }
            s.try_extend_from_slice(orig)?;
        }
        Ok(())
    })
}

/// Validates and transactionally encodes a list of `Timing-Allow-Origin` entries into `out`.
#[inline]
pub fn encode_timing_allow_origin<S: ByteSink + ?Sized>(origins: &[&[u8]], out: &mut S) -> Result<usize, ServerTimingError> {
    encode_timing_allow_origin_dyn(origins, &mut crate::sink::DynSinkRef(out))
}
