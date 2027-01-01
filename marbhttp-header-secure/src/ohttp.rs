//! RFC 9458 Oblivious HTTP (OHTTP) zero-copy message framing and key-configuration codecs.
//!
//! Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]`-compatible wire framing for:
//! - `application/ohttp-keys` key configuration lists (RFC 9458 §3.1)
//! - `message/ohttp-req` encapsulated requests (RFC 9458 §4.3)
//! - `message/ohttp-res` encapsulated responses (RFC 9458 §4.4)
//! - RFC 9458 §4.3 HPKE `info` parameter construction and §4.4 response nonce sizing
//!
//! ```
//! use marbhttp_header_secure::ohttp::{
//!     encode_encapsulated_request, parse_encapsulated_request, HpkeAeadId, HpkeKdfId, HpkeKemId,
//!     OhttpEncapsulatedRequest,
//! };
//! use marbhttp_header_secure::SliceSink;
//!
//! let req = OhttpEncapsulatedRequest {
//!     key_id: 1,
//!     kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16,
//!     kdf_id: HpkeKdfId::HkdfSha256 as u16,
//!     aead_id: HpkeAeadId::Aes128Gcm as u16,
//!     enc: &[0x11; 32],
//!     ciphertext: &[0x22; 24],
//! };
//! let mut buf = [0u8; 128];
//! let mut sink = SliceSink::new(&mut buf);
//! let n = encode_encapsulated_request(&req, &mut sink).unwrap();
//! let parsed = parse_encapsulated_request(&buf[..n]).unwrap();
//! assert_eq!(parsed, req);
//! ```

use core::fmt;

use crate::{as_dyn_sink, write_atomic, ByteSink, SinkOverflow};

/// RFC 9458 §9.2 media type for Oblivious HTTP encapsulated requests.
pub const MEDIA_TYPE_OHTTP_REQ: &[u8] = b"message/ohttp-req";
/// RFC 9458 §9.3 media type for Oblivious HTTP encapsulated responses.
pub const MEDIA_TYPE_OHTTP_RES: &[u8] = b"message/ohttp-res";
/// RFC 9458 §9.1 media type for Oblivious HTTP key configurations.
pub const MEDIA_TYPE_OHTTP_KEYS: &[u8] = b"application/ohttp-keys";
/// RFC 9458 §4.3 HPKE `info` label prefix for Binary HTTP (`message/bhttp`) requests.
pub const OHTTP_REQUEST_INFO_LABEL: &[u8] = b"message/bhttp request\0";
/// RFC 9458 §4.4 HKDF label for response AEAD key derivation.
pub const OHTTP_RESPONSE_KEY_LABEL: &[u8] = b"key";
/// RFC 9458 §4.4 HKDF label for response AEAD nonce derivation.
pub const OHTTP_RESPONSE_NONCE_LABEL: &[u8] = b"nonce";
/// RFC 9458 §4.4 HKDF-Extract salt/info label for response secret derivation.
pub const OHTTP_RESPONSE_EXPORT_LABEL: &[u8] = b"message/bhttp response";

/// Error returned when parsing or encoding RFC 9458 OHTTP structures.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OhttpError {
    /// Input buffer ended before a complete header, key, or payload was read.
    Truncated,
    /// Trailing unconsumed bytes remained after a fixed-structure decode.
    TrailingBytes,
    /// Unrecognized or unsupported RFC 9180 HPKE KEM identifier.
    UnsupportedKem,
    /// Unrecognized or unsupported RFC 9180 HPKE KDF identifier.
    UnsupportedKdf,
    /// Unrecognized or unsupported RFC 9180 HPKE AEAD identifier.
    UnsupportedAead,
    /// Key configuration or fixed-length HPKE field failed validation (e.g. non-4-byte-aligned symmetric-algorithms length, mismatched public key / `enc` / `response_nonce` length).
    InvalidKeyConfig,
    /// Symmetric algorithms list in an OHTTP key configuration was empty.
    EmptySymmetricAlgorithms,
    /// Encapsulated request or response ciphertext was shorter than the AEAD authentication tag length.
    CiphertextTooShort,
    /// Encoded field length exceeded the RFC 9458 16-bit wire length limit (`u16::MAX`).
    LengthOverflow,
    /// Output [`ByteSink`] did not have enough space for the encoded bytes.
    BufferTooSmall,
}

impl fmt::Display for OhttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match *self {
            Self::Truncated => "truncated RFC 9458 OHTTP message",
            Self::TrailingBytes => "trailing bytes in RFC 9458 OHTTP message",
            Self::UnsupportedKem => "unsupported HPKE KEM identifier",
            Self::UnsupportedKdf => "unsupported HPKE KDF identifier",
            Self::UnsupportedAead => "unsupported HPKE AEAD identifier",
            Self::InvalidKeyConfig => "invalid RFC 9458 OHTTP key configuration",
            Self::EmptySymmetricAlgorithms => "empty symmetric algorithms list in OHTTP key configuration",
            Self::CiphertextTooShort => "OHTTP ciphertext shorter than AEAD tag length",
            Self::LengthOverflow => "OHTTP encoded length exceeds u16::MAX",
            Self::BufferTooSmall => "output buffer too small for OHTTP encoding",
        })
    }
}

impl core::error::Error for OhttpError {}

impl From<SinkOverflow> for OhttpError {
    #[inline]
    fn from(_: SinkOverflow) -> Self {
        Self::BufferTooSmall
    }
}

/// RFC 9180 §7.1 HPKE Key Encapsulation Mechanism (KEM) identifiers.
#[repr(u16)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HpkeKemId {
    /// `DHKEM(P-256, HKDF-SHA256)` (`0x0010`).
    DhkemP256HkdfSha256 = 0x0010,
    /// `DHKEM(P-384, HKDF-SHA384)` (`0x0011`).
    DhkemP384HkdfSha384 = 0x0011,
    /// `DHKEM(P-521, HKDF-SHA512)` (`0x0012`).
    DhkemP521HkdfSha512 = 0x0012,
    /// `DHKEM(X25519, HKDF-SHA256)` (`0x0020`).
    DhkemX25519HkdfSha256 = 0x0020,
    /// `DHKEM(X448, HKDF-SHA512)` (`0x0021`).
    DhkemX448HkdfSha512 = 0x0021,
}

impl HpkeKemId {
    /// Converts a raw 16-bit IANA HPKE KEM ID into a typed [`HpkeKemId`].
    #[inline]
    pub const fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x0010 => Some(Self::DhkemP256HkdfSha256),
            0x0011 => Some(Self::DhkemP384HkdfSha384),
            0x0012 => Some(Self::DhkemP521HkdfSha512),
            0x0020 => Some(Self::DhkemX25519HkdfSha256),
            0x0021 => Some(Self::DhkemX448HkdfSha512),
            _ => None,
        }
    }
    /// Returns the RFC 9180 `Nenc` length in bytes of an encapsulated key for this KEM.
    #[inline]
    pub const fn enc_len(self) -> usize {
        match self {
            Self::DhkemP256HkdfSha256 => 65,
            Self::DhkemP384HkdfSha384 => 97,
            Self::DhkemP521HkdfSha512 => 133,
            Self::DhkemX25519HkdfSha256 => 32,
            Self::DhkemX448HkdfSha512 => 56,
        }
    }
    /// Returns the RFC 9180 `Npk` length in bytes of a serialized public key for this KEM.
    #[inline]
    pub const fn public_key_len(self) -> usize {
        self.enc_len()
    }
}

/// RFC 9180 §7.2 HPKE Key Derivation Function (KDF) identifiers.
#[repr(u16)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HpkeKdfId {
    /// `HKDF-SHA256` (`0x0001`).
    HkdfSha256 = 0x0001,
    /// `HKDF-SHA384` (`0x0002`).
    HkdfSha384 = 0x0002,
    /// `HKDF-SHA512` (`0x0003`).
    HkdfSha512 = 0x0003,
}

impl HpkeKdfId {
    /// Converts a raw 16-bit IANA HPKE KDF ID into a typed [`HpkeKdfId`].
    #[inline]
    pub const fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::HkdfSha256),
            0x0002 => Some(Self::HkdfSha384),
            0x0003 => Some(Self::HkdfSha512),
            _ => None,
        }
    }
    /// Returns the RFC 9180 `Nh` output length in bytes for this KDF.
    #[inline]
    pub const fn hash_len(self) -> usize {
        match self {
            Self::HkdfSha256 => 32,
            Self::HkdfSha384 => 48,
            Self::HkdfSha512 => 64,
        }
    }
}

/// RFC 9180 §7.3 HPKE AEAD identifiers.
#[repr(u16)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HpkeAeadId {
    /// `AES-128-GCM` (`0x0001`).
    Aes128Gcm = 0x0001,
    /// `AES-256-GCM` (`0x0002`).
    Aes256Gcm = 0x0002,
    /// `ChaCha20Poly1305` (`0x0003`).
    ChaCha20Poly1305 = 0x0003,
}

impl HpkeAeadId {
    /// Converts a raw 16-bit IANA HPKE AEAD ID into a typed [`HpkeAeadId`].
    #[inline]
    pub const fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::Aes128Gcm),
            0x0002 => Some(Self::Aes256Gcm),
            0x0003 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }
    /// Returns the RFC 9180 `Nk` key length in bytes for this AEAD.
    #[inline]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
    /// Returns the RFC 9180 `Nn` nonce length in bytes for this AEAD.
    #[inline]
    pub const fn nonce_len(self) -> usize {
        12
    }
    /// Returns the RFC 9180 `Nt` authentication tag length in bytes for this AEAD.
    #[inline]
    pub const fn tag_len(self) -> usize {
        16
    }
    /// Returns the RFC 9458 §4.4 response nonce length `max(Nn, Nk)` in bytes.
    #[inline]
    pub const fn response_nonce_len(self) -> usize {
        let (nn, nk) = (self.nonce_len(), self.key_len());
        if nn > nk {
            nn
        } else {
            nk
        }
    }
}

/// Returns the RFC 9458 §4.4 response nonce length `max(Nn, Nk)` in bytes for `aead`.
#[inline]
pub const fn ohttp_response_nonce_len(aead: HpkeAeadId) -> usize {
    aead.response_nonce_len()
}

/// A single `(kdf_id, aead_id)` pair inside an RFC 9458 §3.1 OHTTP key configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OhttpSymmetricSuite {
    /// Raw 16-bit HPKE KDF identifier.
    pub kdf_id: u16,
    /// Raw 16-bit HPKE AEAD identifier.
    pub aead_id: u16,
}

impl OhttpSymmetricSuite {
    /// Returns the typed [`HpkeKdfId`] if recognized.
    #[inline]
    pub const fn kdf(self) -> Option<HpkeKdfId> {
        HpkeKdfId::from_u16(self.kdf_id)
    }
    /// Returns the typed [`HpkeAeadId`] if recognized.
    #[inline]
    pub const fn aead(self) -> Option<HpkeAeadId> {
        HpkeAeadId::from_u16(self.aead_id)
    }
}

/// Zero-copy iterator over [`OhttpSymmetricSuite`] pairs in an [`OhttpKeyConfig`].
#[derive(Clone, Copy, Debug)]
pub struct OhttpSymmetricSuiteIter<'a> {
    rem: &'a [u8],
}

impl Iterator for OhttpSymmetricSuiteIter<'_> {
    type Item = OhttpSymmetricSuite;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (&[k0, k1, a0, a1], rest) = self.rem.split_first_chunk::<4>()?;
        self.rem = rest;
        Some(OhttpSymmetricSuite { kdf_id: u16::from_be_bytes([k0, k1]), aead_id: u16::from_be_bytes([a0, a1]) })
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.rem.len() / 4;
        (n, Some(n))
    }
}

impl ExactSizeIterator for OhttpSymmetricSuiteIter<'_> {}
impl core::iter::FusedIterator for OhttpSymmetricSuiteIter<'_> {}

/// Zero-copy parsed RFC 9458 §3.1 OHTTP Key Configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OhttpKeyConfig<'a> {
    /// 8-bit key identifier.
    pub key_id: u8,
    /// Raw 16-bit HPKE KEM identifier.
    pub kem_id: u16,
    /// Serialized HPKE public key bytes (`Npk` bytes for [`Self::kem_id`]).
    pub public_key: &'a [u8],
    /// Raw big-endian 4-byte `(kdf_id: u16, aead_id: u16)` symmetric algorithm pairs.
    pub symmetric_algorithms: &'a [u8],
}

impl<'a> OhttpKeyConfig<'a> {
    /// Returns the typed [`HpkeKemId`] if recognized.
    #[inline]
    pub const fn kem(&self) -> Option<HpkeKemId> {
        HpkeKemId::from_u16(self.kem_id)
    }
    /// Returns a zero-copy iterator over the advertised [`OhttpSymmetricSuite`] pairs.
    #[inline]
    pub const fn suites(&self) -> OhttpSymmetricSuiteIter<'a> {
        OhttpSymmetricSuiteIter { rem: self.symmetric_algorithms }
    }
}

/// RFC 9180 §7.3 export-only HPKE AEAD identifier (`0xFFFF`), forbidden in OHTTP (RFC 9458 §3.1).
const HPKE_AEAD_EXPORT_ONLY: u16 = 0xFFFF;

#[inline]
fn check_symmetric_algorithms(symmetric_algorithms: &[u8]) -> Result<(), OhttpError> {
    if symmetric_algorithms.is_empty() {
        return Err(OhttpError::EmptySymmetricAlgorithms);
    }
    if (symmetric_algorithms.len() & 3) != 0 {
        return Err(OhttpError::InvalidKeyConfig);
    }
    for &[_, _, a0, a1] in symmetric_algorithms.as_chunks::<4>().0 {
        if u16::from_be_bytes([a0, a1]) == HPKE_AEAD_EXPORT_ONLY {
            return Err(OhttpError::UnsupportedAead);
        }
    }
    Ok(())
}

/// Parses a single RFC 9458 §3.1 OHTTP Key Configuration from `buf`, returning `(config, bytes_consumed)`.
pub fn parse_key_config(buf: &[u8]) -> Result<(OhttpKeyConfig<'_>, usize), OhttpError> {
    let (&[key_id, k0, k1], rest) = buf.split_first_chunk::<3>().ok_or(OhttpError::Truncated)?;
    let kem_id = u16::from_be_bytes([k0, k1]);
    let kem = HpkeKemId::from_u16(kem_id).ok_or(OhttpError::UnsupportedKem)?;
    let pk_len = kem.public_key_len();
    if rest.len() < pk_len + 2 {
        return Err(OhttpError::Truncated);
    }
    let (public_key, after_pk) = rest.split_at(pk_len);
    let sym_len = u16::from_be_bytes([after_pk[0], after_pk[1]]) as usize;
    if sym_len == 0 {
        return Err(OhttpError::EmptySymmetricAlgorithms);
    }
    if (sym_len & 3) != 0 {
        return Err(OhttpError::InvalidKeyConfig);
    }
    let sym_rest = &after_pk[2..];
    if sym_rest.len() < sym_len {
        return Err(OhttpError::Truncated);
    }
    let symmetric_algorithms = &sym_rest[..sym_len];
    check_symmetric_algorithms(symmetric_algorithms)?;
    let consumed = 3 + pk_len + 2 + sym_len;
    Ok((OhttpKeyConfig { key_id, kem_id, public_key, symmetric_algorithms }, consumed))
}

#[inline]
fn validate_key_config(cfg: &OhttpKeyConfig<'_>) -> Result<(usize, u16), OhttpError> {
    let kem = HpkeKemId::from_u16(cfg.kem_id).ok_or(OhttpError::UnsupportedKem)?;
    let pk_len = kem.public_key_len();
    if cfg.public_key.len() != pk_len {
        return Err(OhttpError::InvalidKeyConfig);
    }
    check_symmetric_algorithms(cfg.symmetric_algorithms)?;
    let sym_len = cfg.symmetric_algorithms.len();
    let sym_len_u16 = u16::try_from(sym_len).map_err(|_| OhttpError::LengthOverflow)?;
    let entry_len = 5usize.checked_add(pk_len).and_then(|n| n.checked_add(sym_len)).ok_or(OhttpError::LengthOverflow)?;
    Ok((entry_len, sym_len_u16))
}

#[inline]
fn write_key_config_slice(cfg: &OhttpKeyConfig<'_>, sym_len_u16: u16, dst: &mut [u8]) {
    let pk_len = cfg.public_key.len();
    dst[0] = cfg.key_id;
    dst[1..3].copy_from_slice(&cfg.kem_id.to_be_bytes());
    dst[3..3 + pk_len].copy_from_slice(cfg.public_key);
    dst[3 + pk_len..5 + pk_len].copy_from_slice(&sym_len_u16.to_be_bytes());
    dst[5 + pk_len..].copy_from_slice(cfg.symmetric_algorithms);
}

#[inline]
fn write_key_config_sink(cfg: &OhttpKeyConfig<'_>, sym_len_u16: u16, sink: &mut dyn ByteSink) -> Result<(), OhttpError> {
    let mut hdr = [0u8; 3];
    hdr[0] = cfg.key_id;
    hdr[1..3].copy_from_slice(&cfg.kem_id.to_be_bytes());
    sink.try_extend_from_slice(&hdr)?;
    sink.try_extend_from_slice(cfg.public_key)?;
    sink.try_extend_from_slice(&sym_len_u16.to_be_bytes())?;
    sink.try_extend_from_slice(cfg.symmetric_algorithms)?;
    Ok(())
}

fn encode_key_config_dyn(cfg: &OhttpKeyConfig<'_>, out: &mut dyn ByteSink) -> Result<usize, OhttpError> {
    let (total, sym_len_u16) = validate_key_config(cfg)?;
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        write_key_config_slice(cfg, sym_len_u16, dst);
        return Ok(total);
    }
    out.reserve(total);
    write_atomic(out, |sink| write_key_config_sink(cfg, sym_len_u16, sink))
}

/// Transactionally encodes a single RFC 9458 §3.1 [`OhttpKeyConfig`] into `out`.
#[inline]
pub fn encode_key_config<S: ByteSink + ?Sized>(cfg: &OhttpKeyConfig<'_>, out: &mut S) -> Result<usize, OhttpError> {
    encode_key_config_dyn(cfg, &mut as_dyn_sink(out))
}

/// Zero-copy iterator over length-prefixed [`OhttpKeyConfig`] entries in an `application/ohttp-keys` payload (RFC 9458 §3.1).
#[derive(Clone, Debug)]
pub struct OhttpKeyConfigListIter<'a> {
    rem: &'a [u8],
}

impl<'a> Iterator for OhttpKeyConfigListIter<'a> {
    type Item = Result<OhttpKeyConfig<'a>, OhttpError>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.rem.is_empty() {
            return None;
        }
        let Some((&[l0, l1], rest)) = self.rem.split_first_chunk::<2>() else {
            self.rem = &[];
            return Some(Err(OhttpError::Truncated));
        };
        let len = u16::from_be_bytes([l0, l1]) as usize;
        if rest.len() < len {
            self.rem = &[];
            return Some(Err(OhttpError::Truncated));
        }
        let (entry_bytes, tail) = rest.split_at(len);
        self.rem = tail;
        match parse_key_config(entry_bytes) {
            Ok((cfg, consumed)) if consumed == entry_bytes.len() => Some(Ok(cfg)),
            Ok(_) => Some(Err(OhttpError::TrailingBytes)),
            Err(e) => Some(Err(e)),
        }
    }
}

impl core::iter::FusedIterator for OhttpKeyConfigListIter<'_> {}

/// Returns a zero-copy iterator over RFC 9458 §3.1 `application/ohttp-keys` key configurations.
#[inline]
pub const fn parse_key_configs(buf: &[u8]) -> OhttpKeyConfigListIter<'_> {
    OhttpKeyConfigListIter { rem: buf }
}

fn encode_key_configs_dyn(configs: &[OhttpKeyConfig<'_>], out: &mut dyn ByteSink) -> Result<usize, OhttpError> {
    let mut total = 0usize;
    for cfg in configs {
        let (entry_len, _) = validate_key_config(cfg)?;
        let _ = u16::try_from(entry_len).map_err(|_| OhttpError::LengthOverflow)?;
        total = total.checked_add(2usize.saturating_add(entry_len)).ok_or(OhttpError::LengthOverflow)?;
    }
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        let mut off = 0usize;
        for cfg in configs {
            let entry_len = 5 + cfg.public_key.len() + cfg.symmetric_algorithms.len();
            dst[off..off + 2].copy_from_slice(&(entry_len as u16).to_be_bytes());
            off += 2;
            write_key_config_slice(cfg, cfg.symmetric_algorithms.len() as u16, &mut dst[off..off + entry_len]);
            off += entry_len;
        }
        return Ok(total);
    }
    out.reserve(total);
    write_atomic(out, |sink| {
        for cfg in configs {
            let entry_len = 5 + cfg.public_key.len() + cfg.symmetric_algorithms.len();
            sink.try_extend_from_slice(&(entry_len as u16).to_be_bytes())?;
            write_key_config_sink(cfg, cfg.symmetric_algorithms.len() as u16, sink)?;
        }
        Ok(())
    })
}

/// Transactionally encodes a slice of [`OhttpKeyConfig`] entries as an RFC 9458 §3.1 `application/ohttp-keys` payload.
#[inline]
pub fn encode_key_configs<S: ByteSink + ?Sized>(configs: &[OhttpKeyConfig<'_>], out: &mut S) -> Result<usize, OhttpError> {
    encode_key_configs_dyn(configs, &mut as_dyn_sink(out))
}

/// Zero-copy RFC 9458 §4.3 `message/ohttp-req` Encapsulated Request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OhttpEncapsulatedRequest<'a> {
    /// 8-bit key identifier selecting the server's OHTTP key configuration.
    pub key_id: u8,
    /// Raw 16-bit HPKE KEM identifier.
    pub kem_id: u16,
    /// Raw 16-bit HPKE KDF identifier.
    pub kdf_id: u16,
    /// Raw 16-bit HPKE AEAD identifier.
    pub aead_id: u16,
    /// Encapsulated symmetric key (`Nenc` bytes).
    pub enc: &'a [u8],
    /// AEAD-protected Binary HTTP request ciphertext (including authentication tag).
    pub ciphertext: &'a [u8],
}

/// Parses an RFC 9458 §4.3 `message/ohttp-req` Encapsulated Request from `buf` with zero heap allocations.
pub fn parse_encapsulated_request(buf: &[u8]) -> Result<OhttpEncapsulatedRequest<'_>, OhttpError> {
    let (&[key_id, kem0, kem1, kdf0, kdf1, aead0, aead1], rest) = buf.split_first_chunk::<7>().ok_or(OhttpError::Truncated)?;
    let kem_id = u16::from_be_bytes([kem0, kem1]);
    let kdf_id = u16::from_be_bytes([kdf0, kdf1]);
    let aead_id = u16::from_be_bytes([aead0, aead1]);
    let kem = HpkeKemId::from_u16(kem_id).ok_or(OhttpError::UnsupportedKem)?;
    let _kdf = HpkeKdfId::from_u16(kdf_id).ok_or(OhttpError::UnsupportedKdf)?;
    let aead = HpkeAeadId::from_u16(aead_id).ok_or(OhttpError::UnsupportedAead)?;
    let enc_len = kem.enc_len();
    if rest.len() < enc_len {
        return Err(OhttpError::Truncated);
    }
    let (enc, ciphertext) = rest.split_at(enc_len);
    if ciphertext.len() < aead.tag_len() {
        return Err(OhttpError::CiphertextTooShort);
    }
    Ok(OhttpEncapsulatedRequest { key_id, kem_id, kdf_id, aead_id, enc, ciphertext })
}

fn encode_encapsulated_request_dyn(req: &OhttpEncapsulatedRequest<'_>, out: &mut dyn ByteSink) -> Result<usize, OhttpError> {
    let kem = HpkeKemId::from_u16(req.kem_id).ok_or(OhttpError::UnsupportedKem)?;
    let _kdf = HpkeKdfId::from_u16(req.kdf_id).ok_or(OhttpError::UnsupportedKdf)?;
    let aead = HpkeAeadId::from_u16(req.aead_id).ok_or(OhttpError::UnsupportedAead)?;
    if req.enc.len() != kem.enc_len() {
        return Err(OhttpError::InvalidKeyConfig);
    }
    if req.ciphertext.len() < aead.tag_len() {
        return Err(OhttpError::CiphertextTooShort);
    }
    let total = 7usize.checked_add(req.enc.len()).and_then(|n| n.checked_add(req.ciphertext.len())).ok_or(OhttpError::LengthOverflow)?;
    let mut hdr = [0u8; 7];
    hdr[0] = req.key_id;
    hdr[1..3].copy_from_slice(&req.kem_id.to_be_bytes());
    hdr[3..5].copy_from_slice(&req.kdf_id.to_be_bytes());
    hdr[5..7].copy_from_slice(&req.aead_id.to_be_bytes());
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        let enc_end = 7 + req.enc.len();
        dst[..7].copy_from_slice(&hdr);
        dst[7..enc_end].copy_from_slice(req.enc);
        dst[enc_end..].copy_from_slice(req.ciphertext);
        return Ok(total);
    }
    out.reserve(total);
    write_atomic(out, |sink| {
        sink.try_extend_from_slice(&hdr)?;
        sink.try_extend_from_slice(req.enc)?;
        sink.try_extend_from_slice(req.ciphertext)?;
        Ok(())
    })
}

/// Transactionally encodes an RFC 9458 §4.3 [`OhttpEncapsulatedRequest`] into `out`.
#[inline]
pub fn encode_encapsulated_request<S: ByteSink + ?Sized>(req: &OhttpEncapsulatedRequest<'_>, out: &mut S) -> Result<usize, OhttpError> {
    encode_encapsulated_request_dyn(req, &mut as_dyn_sink(out))
}

/// Writes the RFC 9458 §4.3 HPKE `info` byte string (`"message/bhttp request\0" || hdr`) into `out`.
#[inline]
pub fn encode_request_info<S: ByteSink + ?Sized>(key_id: u8, kem_id: u16, kdf_id: u16, aead_id: u16, out: &mut S) -> Result<usize, OhttpError> {
    if aead_id == HPKE_AEAD_EXPORT_ONLY {
        return Err(OhttpError::UnsupportedAead);
    }
    let mut buf = [0u8; 29];
    buf[..22].copy_from_slice(OHTTP_REQUEST_INFO_LABEL);
    buf[22] = key_id;
    buf[23..25].copy_from_slice(&kem_id.to_be_bytes());
    buf[25..27].copy_from_slice(&kdf_id.to_be_bytes());
    buf[27..29].copy_from_slice(&aead_id.to_be_bytes());
    out.try_extend_from_slice(&buf)?;
    Ok(buf.len())
}

/// Zero-copy RFC 9458 §4.4 `message/ohttp-res` Encapsulated Response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OhttpEncapsulatedResponse<'a> {
    /// Random response nonce (`max(Nn, Nk)` bytes).
    pub response_nonce: &'a [u8],
    /// AEAD-protected Binary HTTP response ciphertext (including authentication tag).
    pub ciphertext: &'a [u8],
}

/// Parses an RFC 9458 §4.4 `message/ohttp-res` Encapsulated Response from `buf` for the negotiated `aead`.
pub fn parse_encapsulated_response(buf: &[u8], aead: HpkeAeadId) -> Result<OhttpEncapsulatedResponse<'_>, OhttpError> {
    let nonce_len = aead.response_nonce_len();
    if buf.len() < nonce_len {
        return Err(OhttpError::Truncated);
    }
    let (response_nonce, ciphertext) = buf.split_at(nonce_len);
    if ciphertext.len() < aead.tag_len() {
        return Err(OhttpError::CiphertextTooShort);
    }
    Ok(OhttpEncapsulatedResponse { response_nonce, ciphertext })
}

fn encode_encapsulated_response_dyn(res: &OhttpEncapsulatedResponse<'_>, aead: HpkeAeadId, out: &mut dyn ByteSink) -> Result<usize, OhttpError> {
    if res.response_nonce.len() != aead.response_nonce_len() {
        return Err(OhttpError::InvalidKeyConfig);
    }
    if res.ciphertext.len() < aead.tag_len() {
        return Err(OhttpError::CiphertextTooShort);
    }
    let total = res.response_nonce.len().checked_add(res.ciphertext.len()).ok_or(OhttpError::LengthOverflow)?;
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        let nl = res.response_nonce.len();
        dst[..nl].copy_from_slice(res.response_nonce);
        dst[nl..].copy_from_slice(res.ciphertext);
        return Ok(total);
    }
    out.reserve(total);
    write_atomic(out, |sink| {
        sink.try_extend_from_slice(res.response_nonce)?;
        sink.try_extend_from_slice(res.ciphertext)?;
        Ok(())
    })
}

/// Transactionally encodes an RFC 9458 §4.4 [`OhttpEncapsulatedResponse`] into `out`.
#[inline]
pub fn encode_encapsulated_response<S: ByteSink + ?Sized>(res: &OhttpEncapsulatedResponse<'_>, aead: HpkeAeadId, out: &mut S) -> Result<usize, OhttpError> {
    encode_encapsulated_response_dyn(res, aead, &mut as_dyn_sink(out))
}
