//! Zero-copy, `no_std`, allocation-free RFC 9421 HTTP Message Signatures (`Signature-Input`, `Signature`, and §2.5 signature-base canonicalization) built on [`crate::sfv`].
//!
//! ```
//! use marbhttp_header_secure::http_sig::{
//!     encode_signature, encode_signature_base, encode_signature_input, parse_signature,
//!     parse_signature_input, ComponentId, DerivedComponent, SignatureParams,
//! };
//! use marbhttp_header_secure::SliceSink;
//!
//! let comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::field(b"host")];
//! let params = SignatureParams::new().with_created(1_618_884_473).with_keyid(b"test-key-rsa-pss");
//!
//! let mut inp_buf = [0u8; 128];
//! let mut inp_sink = SliceSink::new(&mut inp_buf);
//! encode_signature_input(b"sig1", &comps, &params, &mut inp_sink).unwrap();
//! assert_eq!(
//!     inp_sink.as_slice(),
//!     b"sig1=(\"@method\" \"host\");created=1618884473;keyid=\"test-key-rsa-pss\""
//! );
//!
//! let mut it = parse_signature_input(inp_sink.as_slice());
//! let entry = it.next().unwrap().unwrap();
//! assert_eq!((entry.label, entry.params.created, entry.params.keyid), (b"sig1".as_slice(), Some(1_618_884_473), Some(b"test-key-rsa-pss".as_slice())));
//!
//! let mut base_buf = [0u8; 256];
//! let mut base_sink = SliceSink::new(&mut base_buf);
//! encode_signature_base(&comps, &params, |c| match c.name {
//!     b"@method" => Some(b"POST".as_slice()),
//!     b"host" => Some(b"example.com".as_slice()),
//!     _ => None,
//! }, &mut base_sink).unwrap();
//! assert_eq!(
//!     base_sink.as_slice(),
//!     b"\"@method\": POST\n\"host\": example.com\n\"@signature-params\": (\"@method\" \"host\");created=1618884473;keyid=\"test-key-rsa-pss\""
//! );
//!
//! let mut sig_buf = [0u8; 64];
//! let mut sig_sink = SliceSink::new(&mut sig_buf);
//! encode_signature(b"sig1", b"\x01\x02\x03", &mut sig_sink).unwrap();
//! let sig = parse_signature(sig_sink.as_slice()).next().unwrap().unwrap();
//! let mut raw = [0u8; 16];
//! let n = sig.decode_bytes_into(&mut raw).unwrap();
//! assert_eq!(&raw[..n], b"\x01\x02\x03");
//! ```

pub use crate::sig_crypto::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, hmac_sha256, hmac_sha512, verify_hmac_sha256, verify_hmac_sha512};
use crate::{
    base64, doc_err_enum, ensure,
    sfv::{self, BareItem, InnerList, ListMember, SfvError},
    sink::write_atomic,
    trim_ows, write_i64_sink, ByteSink, SinkOverflow, TypedHeader, TypedHeaderName,
};

/// RFC 9421 §6.2 registered HTTP Signature Algorithms.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// `rsa-pss-sha512` (RFC 9421 §3.3.1)
    RsaPssSha512,
    /// `rsa-v1_5-sha256` (RFC 9421 §3.3.2)
    RsaV15Sha256,
    /// `hmac-sha256` (RFC 9421 §3.3.3)
    HmacSha256,
    /// `ecdsa-p256-sha256` (RFC 9421 §3.3.4)
    EcdsaP256Sha256,
    /// `ecdsa-p384-sha384` (RFC 9421 §3.3.5)
    EcdsaP384Sha384,
    /// `ed25519` (RFC 9421 §3.3.6)
    Ed25519,
}

impl SignatureAlgorithm {
    /// Parses an RFC 9421 §6.2 registered `alg` identifier string.
    #[inline]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let &first = b.first()?;
        match (b.len(), first) {
            (7, b'e') if b == b"ed25519" => Some(Self::Ed25519),
            (11, b'h') if b == b"hmac-sha256" => Some(Self::HmacSha256),
            (14, b'r') if b == b"rsa-pss-sha512" => Some(Self::RsaPssSha512),
            (15, b'r') if b == b"rsa-v1_5-sha256" => Some(Self::RsaV15Sha256),
            (17, b'e') if b == b"ecdsa-p256-sha256" => Some(Self::EcdsaP256Sha256),
            (17, b'e') if b == b"ecdsa-p384-sha384" => Some(Self::EcdsaP384Sha384),
            _ => None,
        }
    }

    /// Returns the canonical lowercase RFC 9421 §6.2 algorithm identifier bytes.
    #[inline(always)]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::RsaPssSha512 => b"rsa-pss-sha512",
            Self::RsaV15Sha256 => b"rsa-v1_5-sha256",
            Self::HmacSha256 => b"hmac-sha256",
            Self::EcdsaP256Sha256 => b"ecdsa-p256-sha256",
            Self::EcdsaP384Sha384 => b"ecdsa-p384-sha384",
            Self::Ed25519 => b"ed25519",
        }
    }
}

const SFV_INT_MAX: i64 = 999_999_999_999_999;
const SFV_INT_MIN: i64 = -999_999_999_999_999;

/// Maximum number of covered components accepted in a single signature base calculation.
pub const MAX_COVERED_COMPONENTS: usize = 64;

doc_err_enum! {
    /// Error returned when parsing or encoding RFC 9421 HTTP Message Signature headers or signature bases.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum HttpSigError {
        Empty => "Signature header value was empty.", "empty HTTP signature header";
        InvalidSyntax => "Header violated RFC 9651 Structured Field or RFC 9421 syntax.", "invalid HTTP signature syntax";
        InvalidLabel => "Signature dictionary label was not a valid RFC 9651 key.", "invalid HTTP signature label";
        InvalidComponent => "Covered component identifier or parameters violated RFC 9421 §2.", "invalid HTTP signature component identifier";
        InvalidParam => "Signature metadata parameter had an invalid type or value.", "invalid HTTP signature parameter";
        InvalidSignature => "`Signature` dictionary member was not a valid RFC 9651 Byte Sequence.", "invalid HTTP signature byte sequence";
        DuplicateComponent => "Signature base contained a duplicate covered component identifier (RFC 9421 §2.5).", "duplicate covered component in signature base";
        MissingComponent => "Component value resolver returned `None` for a required covered component.", "missing covered component value";
        Overflow => "Destination [`ByteSink`] or caller buffer overflowed.", "HTTP signature sink overflow";
    }
}

crate::impl_from_sink_overflow!(HttpSigError => Overflow);

impl From<SfvError> for HttpSigError {
    #[inline]
    fn from(e: SfvError) -> Self {
        match e {
            SfvError::Overflow => Self::Overflow,
            SfvError::InvalidKey => Self::InvalidLabel,
            SfvError::NumberOutOfRange | SfvError::InvalidValue => Self::InvalidParam,
            SfvError::InvalidSyntax => Self::InvalidSyntax,
        }
    }
}

/// Standard RFC 9421 §2.2 derived component identifiers.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DerivedComponent {
    /// `@method` (RFC 9421 §2.2.1)
    Method,
    /// `@target-uri` (RFC 9421 §2.2.2)
    TargetUri,
    /// `@authority` (RFC 9421 §2.2.3)
    Authority,
    /// `@scheme` (RFC 9421 §2.2.4)
    Scheme,
    /// `@request-target` (RFC 9421 §2.2.5)
    RequestTarget,
    /// `@path` (RFC 9421 §2.2.6)
    Path,
    /// `@query` (RFC 9421 §2.2.7)
    Query,
    /// `@query-param` (RFC 9421 §2.2.8 — requires `;name="..."`)
    QueryParam,
    /// `@status` (RFC 9421 §2.2.9)
    Status,
}

impl DerivedComponent {
    /// Parses a standard RFC 9421 §2.2 derived component identifier string.
    #[inline]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 5 || b[0] != b'@' {
            return None;
        }
        match (b.len(), b[1]) {
            (5, b'p') if b == b"@path" => Some(Self::Path),
            (6, b'q') if b == b"@query" => Some(Self::Query),
            (7, b'm') if b == b"@method" => Some(Self::Method),
            (7, b's') if b == b"@scheme" => Some(Self::Scheme),
            (7, b's') if b == b"@status" => Some(Self::Status),
            (10, b'a') if b == b"@authority" => Some(Self::Authority),
            (11, b't') if b == b"@target-uri" => Some(Self::TargetUri),
            (12, b'q') if b == b"@query-param" => Some(Self::QueryParam),
            (15, b'r') if b == b"@request-target" => Some(Self::RequestTarget),
            _ => None,
        }
    }

    /// Returns the canonical lowercase wire bytes for this derived component identifier.
    #[inline(always)]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Method => b"@method",
            Self::TargetUri => b"@target-uri",
            Self::Authority => b"@authority",
            Self::Scheme => b"@scheme",
            Self::RequestTarget => b"@request-target",
            Self::Path => b"@path",
            Self::Query => b"@query",
            Self::QueryParam => b"@query-param",
            Self::Status => b"@status",
        }
    }
}

#[inline(always)]
fn is_valid_field_component_name(name: &[u8]) -> bool {
    crate::is_lower_tchar_name(name)
}

#[inline]
fn is_valid_component_name(name: &[u8]) -> bool {
    if name.starts_with(b"@") {
        DerivedComponent::from_bytes(name).is_some()
    } else {
        is_valid_field_component_name(name)
    }
}

#[inline(always)]
fn slice_within(sub: &[u8], raw: Option<sfv::Params<'_>>) -> bool {
    let Some(parent) = raw.map(|p| p.as_bytes()) else {
        return false;
    };
    let base = parent.as_ptr().addr();
    let p = sub.as_ptr().addr();
    p >= base && p.saturating_add(sub.len()) <= base.saturating_add(parent.len())
}

#[inline]
fn encode_sfv_str(val: &[u8], raw_params: Option<sfv::Params<'_>>, s: &mut dyn ByteSink) -> Result<(), HttpSigError> {
    let bare = if slice_within(val, raw_params) { BareItem::RawString(val) } else { BareItem::String(val) };
    let _ = sfv::encode_item(bare, &[], s)?;
    Ok(())
}

#[inline(always)]
fn contains_crlf(bytes: &[u8]) -> bool {
    crate::_swar::find_eol_swar(bytes, 0).is_some()
}

struct NoCrLfSink<'a> {
    inner: &'a mut dyn ByteSink,
    saw_crlf: bool,
}

impl ByteSink for NoCrLfSink<'_> {
    #[inline(always)]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        if byte == b'\r' || byte == b'\n' {
            self.saw_crlf = true;
            return Err(SinkOverflow);
        }
        self.inner.try_push(byte)
    }

    #[inline(always)]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        if contains_crlf(bytes) {
            self.saw_crlf = true;
            return Err(SinkOverflow);
        }
        self.inner.try_extend_from_slice(bytes)
    }

    #[inline(always)]
    fn len(&self) -> usize {
        self.inner.len()
    }

    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        self.inner.truncate(len);
    }

    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        self.inner.reserve(additional);
    }

    #[inline(always)]
    fn is_unbounded(&self) -> bool {
        self.inner.is_unbounded()
    }

    #[inline(always)]
    fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
        self.inner.try_extend_zeros(count)
    }
}

/// Zero-copy RFC 9421 §2.1 covered component identifier (`"name";params`).
#[derive(Clone, Copy, Debug)]
pub struct ComponentId<'a> {
    /// Component name: lowercase HTTP field name (e.g. `b"content-type"`) or derived identifier (e.g. `b"@method"`).
    pub name: &'a [u8],
    /// `;sf` strict structured-field serialization parameter.
    pub sf: bool,
    /// `;key="..."` dictionary member key parameter.
    pub key: Option<&'a [u8]>,
    /// `;bs` binary-wrapped field value parameter.
    pub bs: bool,
    /// `;req` related-request component parameter.
    pub req: bool,
    /// `;tr` trailer field parameter.
    pub tr: bool,
    /// `;name="..."` parameter (required for `@query-param`).
    pub query_param_name: Option<&'a [u8]>,
    raw_params: Option<sfv::Params<'a>>,
    orig_hash: u64,
    raw_dirty: bool,
}

#[inline(always)]
fn hash_opt_slice(h: u64, s: Option<&[u8]>, salt: u64) -> u64 {
    match s {
        Some(b) => crate::_swar::splitmix64(h ^ crate::hash_bytes_wy::<false>(b, salt)),
        None => crate::_swar::splitmix64(h ^ salt),
    }
}

#[inline(always)]
fn hash_component_id(c: &ComponentId<'_>, seed: u64) -> u64 {
    let flags = u64::from(c.sf) | (u64::from(c.bs) << 1) | (u64::from(c.req) << 2) | (u64::from(c.tr) << 3);
    let mut h = crate::hash_bytes_wy::<false>(c.name, seed ^ flags.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    if c.key.is_some() || c.query_param_name.is_some() {
        h = hash_opt_slice(h, c.key, seed ^ 0x517c_c1b7_2722_0a95);
        h = hash_opt_slice(h, c.query_param_name, seed ^ 0x243f_6a88_85a3_08d3);
    }
    h
}

#[inline(always)]
fn hash_sig_params(p: &SignatureParams<'_>) -> u64 {
    const SEED: u64 = 0x243f_6a88_85a3_08d3;
    let mut h = SEED;
    if let Some(v) = p.created {
        h = crate::_swar::splitmix64(h ^ (v as u64) ^ 0x1111_1111_1111_1111);
    }
    if let Some(v) = p.expires {
        h = crate::_swar::splitmix64(h ^ (v as u64) ^ 0x2222_2222_2222_2222);
    }
    h = hash_opt_slice(h, p.nonce, 0x3333_3333_3333_3333);
    h = hash_opt_slice(h, p.alg, 0x4444_4444_4444_4444);
    h = hash_opt_slice(h, p.keyid, 0x5555_5555_5555_5555);
    h = hash_opt_slice(h, p.tag, 0x6666_6666_6666_6666);
    h
}

impl PartialEq for ComponentId<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.sf == other.sf && self.key == other.key && self.bs == other.bs && self.req == other.req && self.tr == other.tr && self.query_param_name == other.query_param_name
    }
}

impl Eq for ComponentId<'_> {}

impl core::hash::Hash for ComponentId<'_> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.sf.hash(state);
        self.key.hash(state);
        self.bs.hash(state);
        self.req.hash(state);
        self.tr.hash(state);
        self.query_param_name.hash(state);
    }
}

impl<'a> ComponentId<'a> {
    /// Creates an HTTP field [`ComponentId`] with `name` (must be lowercase `tchar`).
    #[inline(always)]
    pub const fn field(name: &'a [u8]) -> Self {
        Self { name, sf: false, key: None, bs: false, req: false, tr: false, query_param_name: None, raw_params: None, orig_hash: 0, raw_dirty: false }
    }

    /// Creates a derived [`ComponentId`] from a [`DerivedComponent`].
    #[inline(always)]
    pub const fn derived(kind: DerivedComponent) -> Self {
        Self::field(kind.as_bytes())
    }

    /// Creates a `@query-param;name="..."` [`ComponentId`].
    #[inline(always)]
    pub const fn query_param(param_name: &'a [u8]) -> Self {
        Self { name: b"@query-param", sf: false, key: None, bs: false, req: false, tr: false, query_param_name: Some(param_name), raw_params: None, orig_hash: 0, raw_dirty: false }
    }

    /// Sets `;sf`.
    #[inline(always)]
    pub const fn with_sf(mut self, sf: bool) -> Self {
        self.sf = sf;
        self.raw_dirty = true;
        self
    }

    /// Sets `;key="..."`.
    #[inline(always)]
    pub const fn with_key(mut self, key: &'a [u8]) -> Self {
        self.key = Some(key);
        self.raw_dirty = true;
        self
    }

    /// Sets `;bs`.
    #[inline(always)]
    pub const fn with_bs(mut self, bs: bool) -> Self {
        self.bs = bs;
        self.raw_dirty = true;
        self
    }

    /// Sets `;req`.
    #[inline(always)]
    pub const fn with_req(mut self, req: bool) -> Self {
        self.req = req;
        self.raw_dirty = true;
        self
    }

    /// Sets `;tr`.
    #[inline(always)]
    pub const fn with_tr(mut self, tr: bool) -> Self {
        self.tr = tr;
        self.raw_dirty = true;
        self
    }

    /// Returns `true` if this component is an `@`-prefixed derived component.
    #[inline(always)]
    pub const fn is_derived(&self) -> bool {
        !self.name.is_empty() && self.name[0] == b'@'
    }

    /// Classifies this component as a standard [`DerivedComponent`], if applicable.
    #[inline]
    pub fn derived_kind(&self) -> Option<DerivedComponent> {
        DerivedComponent::from_bytes(self.name)
    }

    /// Validates invariants of this [`ComponentId`] per RFC 9421 §2.
    pub fn validate(&self) -> Result<(), HttpSigError> {
        ensure!(is_valid_component_name(self.name), HttpSigError::InvalidComponent);
        if self.name == b"@query-param" {
            ensure!(self.query_param_name.is_some(), HttpSigError::InvalidComponent);
        } else {
            ensure!(self.query_param_name.is_none(), HttpSigError::InvalidComponent);
        }
        if self.is_derived() {
            ensure!(!self.sf && self.key.is_none() && !self.bs && !self.tr, HttpSigError::InvalidComponent);
            ensure!(!(self.req && self.name == b"@status"), HttpSigError::InvalidComponent);
        } else {
            ensure!(!(self.bs && (self.sf || self.key.is_some())), HttpSigError::InvalidComponent);
        }
        Ok(())
    }

    #[inline]
    fn from_sfv_item_inner<const VALIDATE: bool, const COMPUTE_HASH: bool>(item: sfv::Item<'a>) -> Result<Self, HttpSigError> {
        let BareItem::String(name) = item.bare else {
            return Err(HttpSigError::InvalidComponent);
        };
        let mut comp = Self::field(name);
        if !item.params.is_empty() {
            for (pk, pv) in item.params.iter() {
                let Some(&b0) = pk.first() else {
                    return Err(HttpSigError::InvalidComponent);
                };
                match (pk.len(), b0) {
                    (2, b's') if pk == b"sf" => match pv {
                        BareItem::Boolean(true) => comp.sf = true,
                        _ => return Err(HttpSigError::InvalidComponent),
                    },
                    (2, b'b') if pk == b"bs" => match pv {
                        BareItem::Boolean(true) => comp.bs = true,
                        _ => return Err(HttpSigError::InvalidComponent),
                    },
                    (2, b't') if pk == b"tr" => match pv {
                        BareItem::Boolean(true) => comp.tr = true,
                        _ => return Err(HttpSigError::InvalidComponent),
                    },
                    (3, b'r') if pk == b"req" => match pv {
                        BareItem::Boolean(true) => comp.req = true,
                        _ => return Err(HttpSigError::InvalidComponent),
                    },
                    (3, b'k') if pk == b"key" => match pv {
                        BareItem::String(k) => comp.key = Some(k),
                        _ => return Err(HttpSigError::InvalidComponent),
                    },
                    (4, b'n') if pk == b"name" => match pv {
                        BareItem::String(n) => comp.query_param_name = Some(n),
                        _ => return Err(HttpSigError::InvalidComponent),
                    },
                    _ => return Err(HttpSigError::InvalidComponent),
                }
            }
        }
        if VALIDATE {
            comp.validate()?;
        }
        if COMPUTE_HASH {
            comp.raw_params = Some(item.params);
            comp.orig_hash = hash_component_id(&comp, 0x517c_c1b7_2722_0a95);
        }
        Ok(comp)
    }

    #[inline]
    fn from_sfv_item(item: sfv::Item<'a>) -> Result<Self, HttpSigError> {
        Self::from_sfv_item_inner::<true, true>(item)
    }

    #[inline]
    fn from_sfv_item_validate(item: sfv::Item<'a>) -> Result<Self, HttpSigError> {
        Self::from_sfv_item_inner::<true, false>(item)
    }

    #[inline]
    fn from_sfv_item_trusted(item: sfv::Item<'a>) -> Result<Self, HttpSigError> {
        Self::from_sfv_item_inner::<false, false>(item)
    }

    fn encode_into_validated(&self, s: &mut dyn ByteSink) -> Result<(), HttpSigError> {
        s.try_push(b'"')?;
        s.try_extend_from_slice(self.name)?;
        s.try_push(b'"')?;
        if !self.raw_dirty
            && let Some(raw) = self.raw_params
            && hash_component_id(self, 0x517c_c1b7_2722_0a95) == self.orig_hash
        {
            if !raw.is_empty() {
                let _ = raw.encode(s)?;
            }
            return Ok(());
        }
        if self.sf {
            s.try_extend_from_slice(b";sf")?;
        }
        if let Some(k) = self.key {
            s.try_extend_from_slice(b";key=")?;
            encode_sfv_str(k, self.raw_params, s)?;
        }
        if self.bs {
            s.try_extend_from_slice(b";bs")?;
        }
        if self.req {
            s.try_extend_from_slice(b";req")?;
        }
        if self.tr {
            s.try_extend_from_slice(b";tr")?;
        }
        if let Some(n) = self.query_param_name {
            s.try_extend_from_slice(b";name=")?;
            encode_sfv_str(n, self.raw_params, s)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, HttpSigError> {
        self.validate()?;
        write_atomic(out, |s| {
            let mut st = crate::sink::StageSink::<256>::new(s);
            self.encode_into_validated(&mut st)?;
            st.finish()?;
            Ok(())
        })
    }

    /// Transactionally validates and serializes this [`ComponentId`] into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, HttpSigError> {
        self.encode_dyn(&mut crate::sink::DynSinkRef(out))
    }
}

/// Zero-copy RFC 9421 §2.3 signature metadata parameters.
#[derive(Clone, Copy, Debug, Default)]
pub struct SignatureParams<'a> {
    /// `;created=<unix-timestamp>`
    pub created: Option<i64>,
    /// `;expires=<unix-timestamp>`
    pub expires: Option<i64>,
    /// `;nonce="..."`
    pub nonce: Option<&'a [u8]>,
    /// `;alg="..."`
    pub alg: Option<&'a [u8]>,
    /// `;keyid="..."`
    pub keyid: Option<&'a [u8]>,
    /// `;tag="..."`
    pub tag: Option<&'a [u8]>,
    raw_params: Option<sfv::Params<'a>>,
    orig_hash: u64,
    raw_dirty: bool,
}

impl PartialEq for SignatureParams<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.created == other.created && self.expires == other.expires && self.nonce == other.nonce && self.alg == other.alg && self.keyid == other.keyid && self.tag == other.tag
    }
}

impl Eq for SignatureParams<'_> {}

impl core::hash::Hash for SignatureParams<'_> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.created.hash(state);
        self.expires.hash(state);
        self.nonce.hash(state);
        self.alg.hash(state);
        self.keyid.hash(state);
        self.tag.hash(state);
    }
}

impl<'a> SignatureParams<'a> {
    /// Creates an empty [`SignatureParams`].
    #[inline(always)]
    pub const fn new() -> Self {
        Self { created: None, expires: None, nonce: None, alg: None, keyid: None, tag: None, raw_params: None, orig_hash: 0, raw_dirty: false }
    }

    /// Returns the original parsed RFC 9651 [`sfv::Params`] (preserving parameter order and any extension parameters),
    /// if parsed from wire bytes and not subsequently mutated.
    #[inline]
    pub fn raw_params(&self) -> Option<sfv::Params<'a>> {
        if self.raw_dirty {
            return None;
        }
        let raw = self.raw_params?;
        (hash_sig_params(self) == self.orig_hash).then_some(raw)
    }

    /// Sets `;created=<unix-timestamp>`.
    #[inline(always)]
    pub const fn with_created(mut self, created: i64) -> Self {
        self.created = Some(created);
        self.raw_dirty = true;
        self
    }

    /// Sets `;expires=<unix-timestamp>`.
    #[inline(always)]
    pub const fn with_expires(mut self, expires: i64) -> Self {
        self.expires = Some(expires);
        self.raw_dirty = true;
        self
    }

    /// Sets `;nonce="..."`.
    #[inline(always)]
    pub const fn with_nonce(mut self, nonce: &'a [u8]) -> Self {
        self.nonce = Some(nonce);
        self.raw_dirty = true;
        self
    }

    /// Sets `;alg="..."`.
    #[inline(always)]
    pub const fn with_alg(mut self, alg: &'a [u8]) -> Self {
        self.alg = Some(alg);
        self.raw_dirty = true;
        self
    }

    /// Sets `;keyid="..."`.
    #[inline(always)]
    pub const fn with_keyid(mut self, keyid: &'a [u8]) -> Self {
        self.keyid = Some(keyid);
        self.raw_dirty = true;
        self
    }

    /// Sets `;tag="..."`.
    #[inline(always)]
    pub const fn with_tag(mut self, tag: &'a [u8]) -> Self {
        self.tag = Some(tag);
        self.raw_dirty = true;
        self
    }

    /// Validates `;alg="..."` (if present) against the RFC 9421 §6.2 HTTP Signature Algorithms registry.
    #[inline]
    pub fn validate_alg(&self) -> Result<Option<SignatureAlgorithm>, HttpSigError> {
        match self.alg {
            None => Ok(None),
            Some(alg) => SignatureAlgorithm::from_bytes(alg).map(Some).ok_or(HttpSigError::InvalidParam),
        }
    }

    fn from_sfv_params_inner<const COMPUTE_HASH: bool>(params: sfv::Params<'a>) -> Result<Self, HttpSigError> {
        let mut out = Self::new();
        for (pk, pv) in params.iter() {
            let Some(&b0) = pk.first() else {
                continue;
            };
            match (pk.len(), b0) {
                (3, b'a') if pk == b"alg" => match pv {
                    BareItem::String(s) => out.alg = Some(s),
                    _ => return Err(HttpSigError::InvalidParam),
                },
                (3, b't') if pk == b"tag" => match pv {
                    BareItem::String(s) => out.tag = Some(s),
                    _ => return Err(HttpSigError::InvalidParam),
                },
                (5, b'n') if pk == b"nonce" => match pv {
                    BareItem::String(s) => out.nonce = Some(s),
                    _ => return Err(HttpSigError::InvalidParam),
                },
                (5, b'k') if pk == b"keyid" => match pv {
                    BareItem::String(s) => out.keyid = Some(s),
                    _ => return Err(HttpSigError::InvalidParam),
                },
                (7, b'c') if pk == b"created" => match pv {
                    BareItem::Integer(v) => out.created = Some(v),
                    _ => return Err(HttpSigError::InvalidParam),
                },
                (7, b'e') if pk == b"expires" => match pv {
                    BareItem::Integer(v) => out.expires = Some(v),
                    _ => return Err(HttpSigError::InvalidParam),
                },
                _ => {}
            }
        }
        if COMPUTE_HASH {
            out.raw_params = Some(params);
            out.orig_hash = hash_sig_params(&out);
        }
        Ok(out)
    }

    #[inline]
    fn from_sfv_params(params: sfv::Params<'a>) -> Result<Self, HttpSigError> {
        Self::from_sfv_params_inner::<true>(params)
    }

    fn encode_into(&self, s: &mut dyn ByteSink) -> Result<(), HttpSigError> {
        if let Some(raw) = self.raw_params() {
            let _ = raw.encode(s)?;
            return Ok(());
        }
        if let Some(v) = self.created {
            ensure!((SFV_INT_MIN..=SFV_INT_MAX).contains(&v), HttpSigError::InvalidParam);
            s.try_extend_from_slice(b";created=")?;
            write_i64_sink(v, s)?;
        }
        if let Some(v) = self.expires {
            ensure!((SFV_INT_MIN..=SFV_INT_MAX).contains(&v), HttpSigError::InvalidParam);
            s.try_extend_from_slice(b";expires=")?;
            write_i64_sink(v, s)?;
        }
        if let Some(v) = self.nonce {
            s.try_extend_from_slice(b";nonce=")?;
            encode_sfv_str(v, self.raw_params, s)?;
        }
        if let Some(v) = self.alg {
            s.try_extend_from_slice(b";alg=")?;
            encode_sfv_str(v, self.raw_params, s)?;
        }
        if let Some(v) = self.keyid {
            s.try_extend_from_slice(b";keyid=")?;
            encode_sfv_str(v, self.raw_params, s)?;
        }
        if let Some(v) = self.tag {
            s.try_extend_from_slice(b";tag=")?;
            encode_sfv_str(v, self.raw_params, s)?;
        }
        Ok(())
    }
}

/// Zero-copy iterator over covered [`ComponentId`] entries of a [`SignatureInputEntry`].
#[derive(Clone, Debug)]
pub struct ComponentIter<'a> {
    inner: sfv::InnerListIter<'a>,
}

impl<'a> Iterator for ComponentIter<'a> {
    type Item = Result<ComponentId<'a>, HttpSigError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(ComponentId::from_sfv_item)
    }
}

impl core::iter::FusedIterator for ComponentIter<'_> {}

/// Zero-copy parsed RFC 9421 §4.1 `Signature-Input` dictionary entry (`label=(components);params`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureInputEntry<'a> {
    /// Signature label (RFC 9651 dictionary key, e.g. `b"sig1"`).
    pub label: &'a [u8],
    list: InnerList<'a>,
    /// Parsed RFC 9421 §2.3 signature metadata parameters.
    pub params: SignatureParams<'a>,
}

#[inline(always)]
fn write_parsed_comp_id(item: sfv::Item<'_>, s: &mut dyn ByteSink) -> Result<(), HttpSigError> {
    if item.params.is_empty()
        && let BareItem::String(name) = item.bare
    {
        s.try_push(b'"')?;
        s.try_extend_from_slice(name)?;
        s.try_push(b'"')?;
        return Ok(());
    }
    let _ = item.encode_parsed(s)?;
    Ok(())
}

#[cold]
#[inline(never)]
fn verify_dup_in_prefix<'a>(list: InnerList<'a>, count: usize, comp: &ComponentId<'a>) -> Result<(), HttpSigError> {
    for prev_item in list.iter().take(count) {
        let prev = ComponentId::from_sfv_item_trusted(prev_item)?;
        ensure!(prev != *comp, HttpSigError::DuplicateComponent);
    }
    Ok(())
}

impl<'a> SignatureInputEntry<'a> {
    /// Returns a zero-copy iterator over all covered [`ComponentId`] entries.
    #[inline(always)]
    pub const fn components(&self) -> ComponentIter<'a> {
        ComponentIter { inner: self.list.iter() }
    }

    /// Validates this entry's `;alg` parameter (if present) against RFC 9421 §6.2 registered algorithms.
    #[inline]
    pub fn validate_alg(&self) -> Result<Option<SignatureAlgorithm>, HttpSigError> {
        self.params.validate_alg()
    }

    /// Returns the parsed RFC 9651 [`InnerList`] backing this signature input entry (preserving parameter order and extension parameters).
    #[inline(always)]
    pub const fn inner_list(&self) -> InnerList<'a> {
        self.list
    }

    fn encode_signature_params_into(&self, s: &mut dyn ByteSink) -> Result<(), HttpSigError> {
        s.try_push(b'(')?;
        for (idx, item) in self.list.iter().enumerate() {
            if idx > 0 {
                s.try_push(b' ')?;
            }
            write_parsed_comp_id(item, s)?;
        }
        s.try_push(b')')?;
        if self.params.raw_params() == Some(self.list.params) {
            if !self.list.params.is_empty() {
                let _ = self.list.params.encode(s)?;
            }
            return Ok(());
        }
        self.params.encode_into(s)
    }

    #[inline(never)]
    fn encode_signature_params_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, HttpSigError> {
        if out.is_unbounded() {
            out.reserve(self.list.params.as_bytes().len().saturating_add(64));
        }
        write_atomic(out, |s| {
            let mut st = crate::sink::StageSink::<256>::new(s);
            self.encode_signature_params_into(&mut st)?;
            st.finish()?;
            Ok(())
        })
    }

    /// Transactionally serializes the canonical `@signature-params` value for this entry into `out`,
    /// preserving original parameter order, unknown extension parameters, and wire-escaped strings without double-escaping
    /// when `self.params` is unmodified, or serializing the updated canonical parameters after mutation.
    #[inline]
    pub fn encode_signature_params<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, HttpSigError> {
        self.encode_signature_params_dyn(&mut crate::sink::DynSinkRef(out))
    }

    #[inline(never)]
    fn encode_signature_base_with_dyn(&self, resolve_into: &mut dyn FnMut(&ComponentId<'_>, &mut dyn ByteSink) -> Result<(), HttpSigError>, out: &mut dyn ByteSink) -> Result<usize, HttpSigError> {
        if out.is_unbounded() {
            out.reserve(self.list.params.as_bytes().len().saturating_add(128));
        }
        write_atomic(out, |s| {
            let mut st = crate::sink::StageSink::<512>::new(s);
            for item in self.list.iter() {
                let comp = ComponentId::from_sfv_item_trusted(item)?;
                write_component_line(&comp, |dst| write_parsed_comp_id(item, dst), resolve_into, &mut st)?;
            }
            st.try_extend_from_slice(b"\"@signature-params\": ")?;
            self.encode_signature_params_into(&mut st)?;
            st.finish()?;
            Ok(())
        })
    }

    /// Canonicalizes and transactionally writes an RFC 9421 §2.5 signature base for this parsed entry into `out`,
    /// invoking `resolve_into` to stream each covered component's value.
    ///
    /// Preserves exact component and signature parameter ordering and unknown extension parameters when unmodified,
    /// reflects any mutations to `self.params`, and rejects `\r` or `\n` in resolved values.
    #[inline]
    pub fn encode_signature_base_with<S: ByteSink + ?Sized, F>(&self, mut resolve_into: F, out: &mut S) -> Result<usize, HttpSigError>
    where
        F: FnMut(&ComponentId<'_>, &mut dyn ByteSink) -> Result<(), HttpSigError>,
    {
        self.encode_signature_base_with_dyn(&mut resolve_into, &mut crate::sink::DynSinkRef(out))
    }

    /// Canonicalizes and transactionally writes an RFC 9421 §2.5 signature base for this parsed entry into `out`,
    /// resolving each covered component's value via `resolve`.
    #[inline]
    pub fn encode_signature_base<'v, S: ByteSink + ?Sized>(&self, mut resolve: impl FnMut(&ComponentId<'_>) -> Option<&'v [u8]>, out: &mut S) -> Result<usize, HttpSigError> {
        self.encode_signature_base_with(|c, s| write_resolved_slice(resolve(c), s), out)
    }

    fn from_validated_dict_entry(label: &'a [u8], member: ListMember<'a>) -> Result<Self, HttpSigError> {
        let ListMember::InnerList(list) = member else {
            return Err(HttpSigError::InvalidSyntax);
        };
        let params = SignatureParams::from_sfv_params(list.params)?;
        Ok(Self { label, list, params })
    }

    fn validate_components_list(list: InnerList<'a>) -> Result<(), HttpSigError> {
        const FAST_SEED: u64 = 0xa076_1d64_78bd_642f;
        let mut hashes8 = [0u64; 8];
        let mut count = 0usize;
        let mut it = list.iter();
        while let Some(item) = it.next() {
            if count == 8 {
                let comp8 = ComponentId::from_sfv_item_validate(item)?;
                let h8 = hash_component_id(&comp8, FAST_SEED);
                if hashes8.contains(&h8) {
                    verify_dup_in_prefix(list, 8, &comp8)?;
                }
                check_dups_large_from_9(list, &comp8, it)?;
                break;
            }
            let comp = ComponentId::from_sfv_item_validate(item)?;
            let h = hash_component_id(&comp, FAST_SEED);
            if hashes8[..count].contains(&h) {
                verify_dup_in_prefix(list, count, &comp)?;
            }
            hashes8[count] = h;
            count += 1;
        }
        Ok(())
    }

    fn from_dict_entry(label: &'a [u8], member: ListMember<'a>) -> Result<Self, HttpSigError> {
        let ListMember::InnerList(list) = member else {
            return Err(HttpSigError::InvalidSyntax);
        };
        Self::validate_components_list(list)?;
        let params = SignatureParams::from_sfv_params(list.params)?;
        Ok(Self { label, list, params })
    }
}

#[cold]
#[inline(never)]
fn check_dups_large_from_9<'a>(list: InnerList<'a>, comp8: &ComponentId<'a>, mut it: sfv::InnerListIter<'a>) -> Result<(), HttpSigError> {
    const EMPTY: u8 = 0xFF;
    let seed = crate::_swar::next_intmap_seed();
    let mut tab = [EMPTY; 128];
    let mut hashes = [0u64; MAX_COVERED_COMPONENTS];
    for (idx, item) in list.iter().take(8).enumerate() {
        let comp = ComponentId::from_sfv_item_trusted(item)?;
        let h = hash_component_id(&comp, seed);
        hashes[idx] = h;
        let mut slot = (h as usize) & 127;
        while tab[slot] != EMPTY {
            slot = (slot + 1) & 127;
        }
        tab[slot] = idx as u8;
    }
    let h8 = hash_component_id(comp8, seed);
    let mut s8 = (h8 as usize) & 127;
    while tab[s8] != EMPTY {
        s8 = (s8 + 1) & 127;
    }
    hashes[8] = h8;
    tab[s8] = 8;
    for (count, item) in (9usize..).zip(&mut it) {
        ensure!(count < MAX_COVERED_COMPONENTS, HttpSigError::InvalidComponent);
        let comp = ComponentId::from_sfv_item_validate(item)?;
        let h = hash_component_id(&comp, seed);
        let mut slot = (h as usize) & 127;
        while tab[slot] != EMPTY {
            let prev_idx = tab[slot] as usize;
            if hashes[prev_idx] == h
                && let Some(prev_item) = list.iter().nth(prev_idx)
            {
                let prev = ComponentId::from_sfv_item_trusted(prev_item)?;
                ensure!(prev != comp, HttpSigError::DuplicateComponent);
            }
            slot = (slot + 1) & 127;
        }
        hashes[count] = h;
        tab[slot] = count as u8;
    }
    Ok(())
}

/// Zero-copy streaming iterator over RFC 9421 §4.1 `Signature-Input` entries.
#[derive(Clone, Debug)]
pub struct SignatureInputIter<'a> {
    inner: sfv::DictIter<'a>,
    validated: bool,
}

impl<'a> Iterator for SignatureInputIter<'a> {
    type Item = Result<SignatureInputEntry<'a>, HttpSigError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let res = self.inner.next()?;
        let validated = self.validated;
        Some(res.map_err(HttpSigError::from).and_then(|(k, m)| if validated { SignatureInputEntry::from_validated_dict_entry(k, m) } else { SignatureInputEntry::from_dict_entry(k, m) }))
    }
}

impl core::iter::FusedIterator for SignatureInputIter<'_> {}

/// Parses an RFC 9421 §4.1 `Signature-Input` Structured Field Dictionary into a zero-copy [`SignatureInputIter`].
#[inline(always)]
pub const fn parse_signature_input(input: &[u8]) -> SignatureInputIter<'_> {
    SignatureInputIter { inner: sfv::parse_dict(input), validated: false }
}

#[inline(always)]
const fn parse_signature_input_validated(input: &[u8]) -> SignatureInputIter<'_> {
    SignatureInputIter { inner: sfv::parse_dict(input), validated: true }
}

macro_rules! define_sig_dict_header {
    (
        $(#[$meta:meta])*
        $name:ident,
        header_doc: $header_doc:literal,
        header_name: $header_name:expr,
        len_doc: $len_doc:literal,
        iter: $iter:ident,
        entry: $entry:ident,
        entry_doc: $entry_doc:literal,
        iter_fn: $iter_fn:ident,
        from_member: $from_member:path,
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $name<'a> {
            raw: &'a [u8],
            count: usize,
        }

        impl<'a> $name<'a> {
            #[doc = $len_doc]
            #[inline(always)]
            pub const fn len(&self) -> usize {
                self.count
            }

            /// Returns `true` if this header contains zero entries.
            #[inline(always)]
            pub const fn is_empty(&self) -> bool {
                self.count == 0
            }

            /// Returns the validated raw header bytes.
            #[inline(always)]
            pub const fn as_bytes(&self) -> &'a [u8] {
                self.raw
            }

            #[doc = concat!("Returns a zero-copy iterator over all validated [`", $entry_doc, "`] items.")]
            #[inline(always)]
            pub const fn iter(&self) -> $iter<'a> {
                $iter_fn(self.raw)
            }

            #[doc = concat!("Looks up the last [`", $entry_doc, "`] matching `label` (RFC 9651 §4.2.2 last-wins semantics).")]
            #[inline]
            pub fn get(&self, label: &[u8]) -> Option<$entry<'a>> {
                let mut last: Option<(&'a [u8], ListMember<'a>)> = None;
                for (k, m) in sfv::parse_dict(self.raw).flatten() {
                    if k == label {
                        last = Some((k, m));
                    }
                }
                let (k, m) = last?;
                $from_member(k, m).ok()
            }

            #[doc = concat!("Transactionally encodes this validated `", $header_doc, "` header into `out`.")]
            #[inline]
            pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, HttpSigError> {
                write_atomic(out, |s| Ok(s.try_extend_from_slice(self.raw)?))
            }
        }

        impl<'a> TypedHeader<'a> for $name<'a> {
            type DecodeError = HttpSigError;
            type EncodeError = HttpSigError;
            const NAME: TypedHeaderName = TypedHeaderName::Custom($header_name);

            #[inline]
            fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
                Self::parse(value)
            }

            #[inline]
            fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
                Self::encode(self, out)
            }
        }
    };
}

define_sig_dict_header! {
    /// Zero-copy validated RFC 9421 §4.1 `Signature-Input` header wrapper implementing [`TypedHeader`].
    SignatureInput,
    header_doc: "Signature-Input",
    header_name: b"signature-input",
    len_doc: "Returns the number of labeled signature inputs in this header.",
    iter: SignatureInputIter,
    entry: SignatureInputEntry,
    entry_doc: "SignatureInputEntry",
    iter_fn: parse_signature_input_validated,
    from_member: SignatureInputEntry::from_validated_dict_entry,
}

impl<'a> SignatureInput<'a> {
    /// Validates a complete `Signature-Input` header value in a single zero-allocation pass.
    pub fn parse(input: &'a [u8]) -> Result<Self, HttpSigError> {
        Self::parse_inner::<false>(input)
    }

    #[inline]
    fn parse_inner<const STRICT: bool>(input: &'a [u8]) -> Result<Self, HttpSigError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), HttpSigError::Empty);
        let (mut count, mut alg_err) = (0usize, None);
        for res in sfv::parse_dict(s) {
            let (_, member) = res.map_err(HttpSigError::from)?;
            let ListMember::InnerList(list) = member else {
                return Err(HttpSigError::InvalidSyntax);
            };
            SignatureInputEntry::validate_components_list(list)?;
            let params = SignatureParams::from_sfv_params_inner::<false>(list.params)?;
            if STRICT
                && alg_err.is_none()
                && let Err(e) = params.validate_alg()
            {
                alg_err = Some(e);
            }
            count += 1;
        }
        ensure!(count > 0, HttpSigError::Empty);
        if let Some(e) = alg_err {
            return Err(e);
        }
        Ok(Self { raw: s, count })
    }

    /// Validates a complete `Signature-Input` header in a single pass and additionally verifies that
    /// every entry's `;alg` parameter (if present) is an RFC 9421 §6.2 registered algorithm identifier.
    pub fn parse_strict(input: &'a [u8]) -> Result<Self, HttpSigError> {
        Self::parse_inner::<true>(input)
    }
}

fn validate_components(components: &[ComponentId<'_>]) -> Result<(), HttpSigError> {
    ensure!(components.len() <= MAX_COVERED_COMPONENTS, HttpSigError::InvalidComponent);
    if components.len() <= 8 {
        for (i, c) in components.iter().enumerate() {
            c.validate()?;
            for prev in &components[..i] {
                ensure!(prev != c, HttpSigError::DuplicateComponent);
            }
        }
        return Ok(());
    }
    const EMPTY: u8 = 0xFF;
    let seed = crate::_swar::next_intmap_seed();
    let mut tab = [EMPTY; 128];
    let mut hashes = [0u64; MAX_COVERED_COMPONENTS];
    for (i, c) in components.iter().enumerate() {
        c.validate()?;
        let h = hash_component_id(c, seed);
        let mut slot = (h as usize) & 127;
        while tab[slot] != EMPTY {
            let prev_idx = tab[slot] as usize;
            if hashes[prev_idx] == h {
                ensure!(components[prev_idx] != *c, HttpSigError::DuplicateComponent);
            }
            slot = (slot + 1) & 127;
        }
        hashes[i] = h;
        tab[slot] = i as u8;
    }
    Ok(())
}

fn write_component_line(
    comp: &ComponentId<'_>, write_id: impl FnOnce(&mut dyn ByteSink) -> Result<(), HttpSigError>, resolve_into: &mut dyn FnMut(&ComponentId<'_>, &mut dyn ByteSink) -> Result<(), HttpSigError>, s: &mut dyn ByteSink,
) -> Result<(), HttpSigError> {
    write_id(s)?;
    s.try_extend_from_slice(b": ")?;
    let mut guarded = NoCrLfSink { inner: s, saw_crlf: false };
    let res = resolve_into(comp, &mut guarded);
    if guarded.saw_crlf {
        return Err(HttpSigError::InvalidComponent);
    }
    res?;
    s.try_push(b'\n')?;
    Ok(())
}

#[inline]
fn write_resolved_slice(val: Option<&[u8]>, s: &mut dyn ByteSink) -> Result<(), HttpSigError> {
    let val = val.ok_or(HttpSigError::MissingComponent)?;
    s.try_extend_from_slice(val)?;
    Ok(())
}

fn write_sig_params_value(components: &[ComponentId<'_>], params: &SignatureParams<'_>, s: &mut dyn ByteSink) -> Result<(), HttpSigError> {
    s.try_push(b'(')?;
    for (i, c) in components.iter().enumerate() {
        if i > 0 {
            s.try_push(b' ')?;
        }
        c.encode_into_validated(s)?;
    }
    s.try_push(b')')?;
    params.encode_into(s)
}

#[inline(never)]
fn encode_signature_input_dyn(label: &[u8], components: &[ComponentId<'_>], params: &SignatureParams<'_>, out: &mut dyn ByteSink) -> Result<usize, HttpSigError> {
    ensure!(crate::sfv::is_valid_key(label), HttpSigError::InvalidLabel);
    validate_components(components)?;
    if out.is_unbounded() {
        out.reserve(label.len().saturating_add(components.len() * 16).saturating_add(64));
    }
    write_atomic(out, |s| {
        let mut st = crate::sink::StageSink::<256>::new(s);
        st.try_extend_from_slice(label)?;
        st.try_push(b'=')?;
        write_sig_params_value(components, params, &mut st)?;
        st.finish()?;
        Ok(())
    })
}

/// Validates and transactionally encodes a single `Signature-Input` dictionary member (`label=(components);params`) into `out`.
#[inline]
pub fn encode_signature_input<S: ByteSink + ?Sized>(label: &[u8], components: &[ComponentId<'_>], params: &SignatureParams<'_>, out: &mut S) -> Result<usize, HttpSigError> {
    encode_signature_input_dyn(label, components, params, &mut crate::sink::DynSinkRef(out))
}

/// Zero-copy parsed RFC 9421 §4.2 `Signature` dictionary entry (`label=:base64:`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureEntry<'a> {
    /// Signature label (RFC 9651 dictionary key, e.g. `b"sig1"`).
    pub label: &'a [u8],
    /// Validated standard Base64 bytes inside `:...:`.
    pub value_b64: &'a [u8],
}

impl<'a> SignatureEntry<'a> {
    /// Constant-time decodes the signature byte sequence into `dst`, returning bytes written.
    #[inline]
    pub fn decode_bytes_into(&self, dst: &mut [u8]) -> Result<usize, HttpSigError> {
        if self.value_b64.is_empty() {
            return Ok(0);
        }
        let pad = base64::pad_len(self.value_b64).ok_or(HttpSigError::InvalidSignature)?;
        let expected = (self.value_b64.len() / 4) * 3 - pad;
        ensure!(dst.len() >= expected, HttpSigError::Overflow);
        let (out_len, bad) = base64::decode_standard_ct(self.value_b64, dst).ok_or(HttpSigError::InvalidSignature)?;
        ensure!(bad == 0, HttpSigError::InvalidSignature);
        Ok(out_len)
    }
    fn from_dict_entry(label: &'a [u8], member: ListMember<'a>) -> Result<Self, HttpSigError> {
        let ListMember::Item(item) = member else {
            return Err(HttpSigError::InvalidSignature);
        };
        let BareItem::ByteSequence(value_b64) = item.bare else {
            return Err(HttpSigError::InvalidSignature);
        };
        Ok(SignatureEntry { label, value_b64 })
    }
}

/// Zero-copy streaming iterator over RFC 9421 §4.2 `Signature` entries.
#[derive(Clone, Debug)]
pub struct SignatureIter<'a> {
    inner: sfv::DictIter<'a>,
}

impl<'a> Iterator for SignatureIter<'a> {
    type Item = Result<SignatureEntry<'a>, HttpSigError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let res = self.inner.next()?;
        Some(res.map_err(HttpSigError::from).and_then(|(label, member)| SignatureEntry::from_dict_entry(label, member)))
    }
}

impl core::iter::FusedIterator for SignatureIter<'_> {}

/// Parses an RFC 9421 §4.2 `Signature` Structured Field Dictionary into a zero-copy [`SignatureIter`].
#[inline(always)]
pub const fn parse_signature(input: &[u8]) -> SignatureIter<'_> {
    SignatureIter { inner: sfv::parse_dict(input) }
}

define_sig_dict_header! {
    /// Zero-copy validated RFC 9421 §4.2 `Signature` header wrapper implementing [`TypedHeader`].
    Signature,
    header_doc: "Signature",
    header_name: b"signature",
    len_doc: "Returns the number of labeled signatures in this header.",
    iter: SignatureIter,
    entry: SignatureEntry,
    entry_doc: "SignatureEntry",
    iter_fn: parse_signature,
    from_member: SignatureEntry::from_dict_entry,
}

impl<'a> Signature<'a> {
    /// Validates a complete `Signature` header value in a single zero-allocation pass.
    pub fn parse(input: &'a [u8]) -> Result<Self, HttpSigError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), HttpSigError::Empty);
        let mut count = 0usize;
        for res in parse_signature(s) {
            let _ = res?;
            count += 1;
        }
        ensure!(count > 0, HttpSigError::Empty);
        Ok(Self { raw: s, count })
    }
}

#[inline(never)]
fn encode_signature_b64_dyn(label: &[u8], b64: &[u8], out: &mut dyn ByteSink) -> Result<usize, HttpSigError> {
    ensure!(crate::sfv::is_valid_key(label), HttpSigError::InvalidLabel);
    ensure!(base64::is_valid_standard(b64, true), HttpSigError::InvalidSignature);
    if out.is_unbounded() {
        out.reserve(label.len().saturating_add(b64.len()).saturating_add(3));
    }
    write_atomic(out, |s| {
        let mut st = crate::sink::StageSink::<256>::new(s);
        st.try_extend_from_slice(label)?;
        st.try_extend_from_slice(b"=:")?;
        st.try_extend_from_slice(b64)?;
        st.try_push(b':')?;
        st.finish()?;
        Ok(())
    })
}

/// Validates and transactionally encodes a `Signature` dictionary member (`label=:b64:`) from pre-encoded standard Base64 bytes.
#[inline]
pub fn encode_signature_b64<S: ByteSink + ?Sized>(label: &[u8], b64: &[u8], out: &mut S) -> Result<usize, HttpSigError> {
    encode_signature_b64_dyn(label, b64, &mut crate::sink::DynSinkRef(out))
}

#[inline(never)]
fn encode_signature_dyn(label: &[u8], raw_sig: &[u8], out: &mut dyn ByteSink) -> Result<usize, HttpSigError> {
    ensure!(crate::sfv::is_valid_key(label), HttpSigError::InvalidLabel);
    let b64_len = raw_sig.len().div_ceil(3).checked_mul(4).ok_or(HttpSigError::Overflow)?;
    let total = label.len().checked_add(3).and_then(|n| n.checked_add(b64_len)).ok_or(HttpSigError::Overflow)?;
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        let kl = label.len();
        dst[..kl].copy_from_slice(label);
        dst[kl] = b'=';
        dst[kl + 1] = b':';
        if !raw_sig.is_empty() {
            let _ = base64::encode_standard(raw_sig, &mut dst[kl + 2..kl + 2 + b64_len]);
        }
        dst[kl + 2 + b64_len] = b':';
        return Ok(total);
    }
    if out.is_unbounded() {
        out.reserve(total);
    }
    write_atomic(out, |s| {
        let mut st = crate::sink::StageSink::<256>::new(s);
        st.try_extend_from_slice(label)?;
        st.try_extend_from_slice(b"=:")?;
        let mut chunk = [0u8; 64];
        let mut rem = raw_sig;
        while rem.len() >= 48 {
            let _ = base64::encode_slice(&rem[..48], &mut chunk);
            st.try_extend_from_slice(&chunk)?;
            rem = &rem[48..];
        }
        if !rem.is_empty() {
            let n = base64::encode_standard(rem, &mut chunk);
            st.try_extend_from_slice(&chunk[..n])?;
        }
        st.try_push(b':')?;
        st.finish()?;
        Ok(())
    })
}

/// Validates and transactionally encodes raw signature bytes as a `Signature` dictionary member (`label=:base64:`) in constant time.
#[inline]
pub fn encode_signature<S: ByteSink + ?Sized>(label: &[u8], raw_sig: &[u8], out: &mut S) -> Result<usize, HttpSigError> {
    encode_signature_dyn(label, raw_sig, &mut crate::sink::DynSinkRef(out))
}

#[inline(never)]
fn encode_signature_base_with_dyn(
    components: &[ComponentId<'_>], params: &SignatureParams<'_>, resolve_into: &mut dyn FnMut(&ComponentId<'_>, &mut dyn ByteSink) -> Result<(), HttpSigError>, out: &mut dyn ByteSink,
) -> Result<usize, HttpSigError> {
    validate_components(components)?;
    if out.is_unbounded() {
        out.reserve(components.len().saturating_mul(48).saturating_add(96));
    }
    write_atomic(out, |s| {
        let mut st = crate::sink::StageSink::<512>::new(s);
        for c in components {
            write_component_line(c, |dst| c.encode_into_validated(dst), resolve_into, &mut st)?;
        }
        st.try_extend_from_slice(b"\"@signature-params\": ")?;
        write_sig_params_value(components, params, &mut st)?;
        st.finish()?;
        Ok(())
    })
}

/// Canonicalizes and transactionally writes an RFC 9421 §2.5 signature base into `out`,
/// invoking `resolve_into` to stream each covered component's canonical value directly into the sink.
///
/// Rejects duplicate covered component identifiers and `\r` / `\n` in resolved values per RFC 9421 §2.5.
#[inline]
pub fn encode_signature_base_with<S: ByteSink + ?Sized, F>(components: &[ComponentId<'_>], params: &SignatureParams<'_>, mut resolve_into: F, out: &mut S) -> Result<usize, HttpSigError>
where
    F: FnMut(&ComponentId<'_>, &mut dyn ByteSink) -> Result<(), HttpSigError>,
{
    encode_signature_base_with_dyn(components, params, &mut resolve_into, &mut crate::sink::DynSinkRef(out))
}

/// Canonicalizes and transactionally writes an RFC 9421 §2.5 signature base into `out`,
/// resolving each covered component's canonical value via `resolve`.
///
/// Rejects duplicate covered component identifiers and `\r` / `\n` in resolved values per RFC 9421 §2.5,
/// and returns [`HttpSigError::MissingComponent`] if `resolve` returns `None`.
#[inline]
pub fn encode_signature_base<'v, S: ByteSink + ?Sized>(
    components: &[ComponentId<'_>], params: &SignatureParams<'_>, mut resolve: impl FnMut(&ComponentId<'_>) -> Option<&'v [u8]>, out: &mut S,
) -> Result<usize, HttpSigError> {
    encode_signature_base_with(components, params, |c, s| write_resolved_slice(resolve(c), s), out)
}
