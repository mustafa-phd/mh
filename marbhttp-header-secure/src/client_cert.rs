//! Zero-copy, `no_std`, allocation-free RFC 9440 `Client-Cert` and `Client-Cert-Chain`
//! Structured Field codecs built on [`crate::sfv`] and [`crate::base64`].
//!
//! ```
//! use marbhttp_header_secure::client_cert::{
//!     encode_client_cert, encode_client_cert_chain, ClientCert, ClientCertChain,
//! };
//! use marbhttp_header_secure::SliceSink;
//!
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! encode_client_cert(b"\x30\x82\x01\x0a", &mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b":MIIBCg==:");
//!
//! let cert = ClientCert::parse(sink.as_slice()).unwrap();
//! assert_eq!(cert.base64(), b"MIIBCg==");
//! assert_eq!(cert.decoded_len(), 4);
//! let mut der_buf = [0u8; 16];
//! let mut der_sink = SliceSink::new(&mut der_buf);
//! cert.decode_der_into(&mut der_sink).unwrap();
//! assert_eq!(der_sink.as_slice(), b"\x30\x82\x01\x0a");
//!
//! let mut cbuf = [0u8; 128];
//! let mut csink = SliceSink::new(&mut cbuf);
//! encode_client_cert_chain(&[b"\x30\x01", b"\x30\x02"], &mut csink).unwrap();
//! let chain = ClientCertChain::parse(csink.as_slice()).unwrap();
//! assert_eq!(chain.len(), 2);
//! ```

use crate::{
    base64, doc_err_enum, ensure,
    sfv::{self, BareItem, ListMember, SfvError},
    sink::write_atomic,
    trim_ows, ByteSink, TypedHeader, TypedHeaderName,
};

doc_err_enum! {
    /// Error returned when parsing or encoding RFC 9440 `Client-Cert` or `Client-Cert-Chain` headers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum ClientCertError {
        Empty => "Header value or certificate DER payload was empty.", "empty client-cert header";
        InvalidSyntax => "Header violated RFC 9651 Structured Field or RFC 9440 Byte Sequence syntax.", "invalid client-cert syntax";
        InvalidBase64 => "Byte sequence payload was not valid padded standard Base64.", "invalid client-cert base64";
        Overflow => "Destination [`ByteSink`] overflowed.", "client-cert sink overflow";
    }
}

crate::impl_from_sink_overflow!(ClientCertError => Overflow);

impl From<SfvError> for ClientCertError {
    #[inline]
    fn from(e: SfvError) -> Self {
        match e {
            SfvError::Overflow => Self::Overflow,
            _ => Self::InvalidSyntax,
        }
    }
}

#[inline]
fn validate_cert_b64(b64: &[u8]) -> Result<(), ClientCertError> {
    ensure!(!b64.is_empty(), ClientCertError::Empty);
    ensure!(base64::is_valid_standard(b64, false), ClientCertError::InvalidBase64);
    Ok(())
}

#[inline]
fn write_der_byte_seq(der: &[u8], out: &mut dyn ByteSink) -> Result<(), ClientCertError> {
    ensure!(!der.is_empty(), ClientCertError::Empty);
    out.try_push(b':')?;
    let mut chunk_buf = [0u8; 64];
    let mut rest = der;
    while rest.len() >= 48 {
        let (head, tail) = rest.split_at(48);
        let n = base64::encode_standard(head, &mut chunk_buf);
        out.try_extend_from_slice(&chunk_buf[..n])?;
        rest = tail;
    }
    if !rest.is_empty() {
        let n = base64::encode_standard(rest, &mut chunk_buf);
        out.try_extend_from_slice(&chunk_buf[..n])?;
    }
    out.try_push(b':')?;
    Ok(())
}

/// Zero-copy parsed RFC 9440 §2 `Client-Cert` Structured Field Byte Sequence Item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientCert<'a> {
    raw_b64: &'a [u8],
}

impl<'a> ClientCert<'a> {
    /// Parses and validates an RFC 9440 `Client-Cert` header value (`:<base64>:`).
    pub fn parse(input: &'a [u8]) -> Result<Self, ClientCertError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), ClientCertError::Empty);
        let item = sfv::parse_item(s)?;
        match item.bare {
            BareItem::ByteSequence(b64) => {
                validate_cert_b64(b64)?;
                Ok(Self { raw_b64: b64 })
            }
            _ => Err(ClientCertError::InvalidSyntax),
        }
    }

    /// Returns the validated Base64 payload slice (without the surrounding `:` delimiters).
    #[inline]
    pub const fn base64(&self) -> &'a [u8] {
        self.raw_b64
    }

    /// Returns the exact decoded DER certificate byte length.
    #[inline]
    pub fn decoded_len(&self) -> usize {
        let pad = base64::pad_len(self.raw_b64).unwrap_or(0);
        (self.raw_b64.len() / 4) * 3 - pad
    }

    #[inline(never)]
    fn decode_der_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, ClientCertError> {
        let expected = self.decoded_len();
        if out.is_unbounded() {
            out.reserve(expected);
        }
        write_atomic(out, |s| {
            let mut rest = self.raw_b64;
            let mut tmp = [0u8; 48];
            while rest.len() > 64 {
                let (head, tail) = rest.split_at(64);
                let (n, err) = base64::decode_standard_ct(head, &mut tmp).ok_or(ClientCertError::InvalidBase64)?;
                ensure!(err == 0, ClientCertError::InvalidBase64);
                s.try_extend_from_slice(&tmp[..n])?;
                rest = tail;
            }
            if !rest.is_empty() {
                let (n, err) = base64::decode_standard_ct(rest, &mut tmp).ok_or(ClientCertError::InvalidBase64)?;
                ensure!(err == 0, ClientCertError::InvalidBase64);
                s.try_extend_from_slice(&tmp[..n])?;
            }
            Ok(())
        })
    }

    /// Transactionally decodes the DER-encoded X.509 certificate into `out` without heap allocation.
    #[inline]
    pub fn decode_der_into<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ClientCertError> {
        self.decode_der_dyn(&mut crate::sink::DynSinkRef(out))
    }

    /// Decodes the DER-encoded X.509 certificate into a newly allocated `Vec<u8>`.
    #[cfg(feature = "alloc")]
    pub fn decode_der(&self) -> Result<alloc::vec::Vec<u8>, ClientCertError> {
        let mut out = alloc::vec::Vec::with_capacity(self.decoded_len());
        self.decode_der_into(&mut out)?;
        Ok(out)
    }

    /// Transactionally encodes this `Client-Cert` value (`:<base64>:`) into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ClientCertError> {
        write_atomic(out, |s| {
            s.try_push(b':')?;
            s.try_extend_from_slice(self.raw_b64)?;
            s.try_push(b':')?;
            Ok(())
        })
    }
}

impl<'a> TypedHeader<'a> for ClientCert<'a> {
    type DecodeError = ClientCertError;
    type EncodeError = ClientCertError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"client-cert");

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
fn encode_client_cert_dyn(der: &[u8], out: &mut dyn ByteSink) -> Result<usize, ClientCertError> {
    write_atomic(out, |s| write_der_byte_seq(der, s))
}

/// Transactionally Base64-encodes a raw DER certificate as an RFC 9440 `Client-Cert` header value (`:<base64>:`).
#[inline]
pub fn encode_client_cert<S: ByteSink + ?Sized>(der: &[u8], out: &mut S) -> Result<usize, ClientCertError> {
    encode_client_cert_dyn(der, &mut crate::sink::DynSinkRef(out))
}

/// Zero-copy iterator over validated [`ClientCert`] entries in an RFC 9440 `Client-Cert-Chain` header.
#[derive(Clone, Debug)]
pub struct ClientCertChainIter<'a> {
    inner: sfv::ListIter<'a>,
}

impl<'a> Iterator for ClientCertChainIter<'a> {
    type Item = Result<ClientCert<'a>, ClientCertError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let member = match self.inner.next()? {
            Ok(m) => m,
            Err(e) => return Some(Err(e.into())),
        };
        match member {
            ListMember::Item(it) => match it.bare {
                BareItem::ByteSequence(b64) => Some(validate_cert_b64(b64).map(|()| ClientCert { raw_b64: b64 })),
                _ => Some(Err(ClientCertError::InvalidSyntax)),
            },
            ListMember::InnerList(_) => Some(Err(ClientCertError::InvalidSyntax)),
        }
    }
}

impl core::iter::FusedIterator for ClientCertChainIter<'_> {}

/// Zero-copy validated RFC 9440 §2.2 `Client-Cert-Chain` Structured Field List of Byte Sequences.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientCertChain<'a> {
    raw: &'a [u8],
    count: usize,
}

impl<'a> ClientCertChain<'a> {
    /// Parses and validates an RFC 9440 `Client-Cert-Chain` header value in a single zero-allocation pass.
    pub fn parse(input: &'a [u8]) -> Result<Self, ClientCertError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), ClientCertError::Empty);
        let mut count = 0usize;
        for cert in (ClientCertChainIter { inner: sfv::parse_list(s) }) {
            let _ = cert?;
            count += 1;
        }
        ensure!(count > 0, ClientCertError::Empty);
        Ok(Self { raw: s, count })
    }

    /// Returns the number of certificates in the chain.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if the chain contains zero certificates.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the validated raw header bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns a zero-copy iterator over all [`ClientCert`] entries in the chain.
    #[inline]
    pub const fn iter(&self) -> ClientCertChainIter<'a> {
        ClientCertChainIter { inner: sfv::parse_list(self.raw) }
    }

    /// Transactionally encodes this validated `Client-Cert-Chain` header into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ClientCertError> {
        write_atomic(out, |s| Ok(s.try_extend_from_slice(self.raw)?))
    }
}

impl<'a> TypedHeader<'a> for ClientCertChain<'a> {
    type DecodeError = ClientCertError;
    type EncodeError = ClientCertError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"client-cert-chain");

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
fn encode_client_cert_chain_dyn(chain_der: &[&[u8]], out: &mut dyn ByteSink) -> Result<usize, ClientCertError> {
    ensure!(!chain_der.is_empty(), ClientCertError::Empty);
    write_atomic(out, |s| {
        for (i, der) in chain_der.iter().enumerate() {
            if i > 0 {
                s.try_extend_from_slice(b", ")?;
            }
            write_der_byte_seq(der, s)?;
        }
        Ok(())
    })
}

/// Transactionally Base64-encodes a slice of raw DER certificates as an RFC 9440 `Client-Cert-Chain` header value.
#[inline]
pub fn encode_client_cert_chain<S: ByteSink + ?Sized>(chain_der: &[&[u8]], out: &mut S) -> Result<usize, ClientCertError> {
    encode_client_cert_chain_dyn(chain_der, &mut crate::sink::DynSinkRef(out))
}
