//! Standalone, zero-dependency, `no_std`-capable HTTP/1.x head security validator.
//!
//! ```
//! use marbhttp_header_secure::{Header, SecureConfig, Span, validate_request_headers_strict, validate_response_headers};
//! let sp = |off, len| Span { off, len };
//! let raw = b"GET /ws HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive, upgrade\r\nUpgrade: websocket\r\n\r\n";
//! let hs = [Header { name: sp(18, 4), value: sp(24, 6) }, Header { name: sp(32, 10), value: sp(44, 19) }, Header { name: sp(65, 7), value: sp(74, 9) }];
//! let cfg = SecureConfig::new().with_max_headers(32).with_max_content_length(1 << 20);
//! let m = validate_request_headers_strict(raw, &hs, &cfg, Some(sp(4, 3)), 1, Some(sp(0, 3))).unwrap();
//! assert!(m.should_keep_alive_request(1) && m.is_protocol_upgrade());
//! let r = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
//! let rm = validate_response_headers(r, &[Header { name: sp(17, 14), value: sp(33, 1) }], &cfg, 1, Some(200)).unwrap();
//! assert_eq!((rm.content_length, rm.should_keep_alive_response(1, Some(200))), (Some(4), true));
//! let r304 = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n";
//! let m304 = validate_response_headers(r304, &[Header { name: sp(27, 14), value: sp(43, 2) }], &cfg, 1, Some(304)).unwrap();
//! assert_eq!((m304.content_length, m304.should_keep_alive_response(1, Some(304))), (Some(42), true));
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#[cfg(feature = "alloc")]
extern crate alloc;
pub mod altsvc;
#[cfg(feature = "alloc")]
mod arena;
pub mod auth;
#[cfg(feature = "extensions")]
pub mod baggage;
#[doc(hidden)]
pub mod base64;
#[doc(hidden)]
pub mod binary_http;
pub mod browser_sec;
pub mod cache;
pub mod cdn_cache;
#[cfg(feature = "crypto")]
pub mod client_cert;
mod codec;
#[cfg(feature = "extensions")]
pub mod compression_dict;
pub mod cond;
pub mod content_disposition;
pub mod cookie;
pub mod cors;
pub mod csp;
pub mod digest;
#[cfg(feature = "proto-h2-h3")]
pub mod early_data;
#[cfg(feature = "alloc")]
mod extensions;
pub mod forwarded;
#[cfg(feature = "alloc")]
mod head;
#[cfg(feature = "alloc")]
mod header_map;
mod hsts;
mod http1_encode;
#[cfg(feature = "crypto")]
pub mod http_sig;
#[doc(hidden)]
pub mod huffman;
mod known_header;
pub mod link;
#[cfg(feature = "proto-h2-h3")]
pub mod masque_ip;
pub mod media;
#[cfg(feature = "crypto")]
pub mod ohttp;
pub mod origin;
#[cfg(all(feature = "alloc", feature = "pool"))]
pub mod pool;
mod priority;
#[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
#[doc(hidden)]
pub mod proto_shared;
#[cfg(feature = "proto-h2-h3")]
pub mod proxy_status;
pub mod range;
#[cfg(feature = "extensions")]
pub mod redirect;
#[cfg(feature = "extensions")]
pub mod server_timing;
pub mod sig_crypto;
mod sink;
pub mod trace_context;
mod trailer_allowlist;
pub mod transcode;
mod typed;
mod types;
pub mod uri;
mod validate;
pub mod websocket;
#[cfg(feature = "proto-h2-h3")]
pub mod webtransport;
pub use _swar::seed_intmap_entropy;
#[cfg(feature = "alloc")]
pub use altsvc::{AltSvcCache, AltSvcCacheConfig, CachedAltSvc, OriginKey, OriginKeyRef};
pub use binary_http::RequestMethod;
#[cfg(feature = "proto-h2-h3")]
pub use codec::{capsule, varint};
pub use codec::{prefixed_int, IndexingMode};
#[cfg(feature = "proto-h2-h3")]
pub use early_data::{EarlyData, EarlyDataDecision, EarlyDataError, EarlyDataPolicy, EarlyDataRequest, TooEarlyReason};
#[cfg(feature = "alloc")]
pub use extensions::Extensions;
pub use forwarded::{IpCidr, Ipv4Cidr, Ipv6Cidr};
#[cfg(feature = "alloc")]
pub use head::{sanitize_hop_by_hop, RequestHead, ResponseHead};
#[cfg(feature = "alloc")]
#[doc(hidden)]
pub use header_map::HeaderMapOutboundIter;
#[cfg(feature = "alloc")]
pub use header_map::{
    Entry, HeaderKey, HeaderMap, HeaderMapAllValues, HeaderMapDrain, HeaderMapFlagsIter, HeaderMapIndexingIter, HeaderMapIntoIter, HeaderMapIter, HeaderMapKeys, HeaderMapStrValues, HeaderMapValues, OccupiedEntry,
    VacantEntry,
};
pub use hsts::{parse_hsts, HstsError, StrictTransportSecurity};
pub(crate) use http1_encode::http1_status_prefix;
pub use http1_encode::{canonical_reason, encode_http1_request_head, encode_http1_request_head_version, encode_http1_response_head, encode_http1_response_head_version, Http1EncodeError};
#[cfg(feature = "alloc")]
pub use http1_encode::{encode_http1_request_head_map, encode_http1_request_head_map_version, encode_http1_response_head_map, encode_http1_response_head_map_version};
#[cfg(feature = "std")]
pub use http1_encode::{
    write_http1_request_map_vectored, write_http1_request_map_vectored_version, write_http1_request_vectored, write_http1_request_vectored_version, write_http1_response_map_vectored,
    write_http1_response_map_vectored_version, write_http1_response_vectored, write_http1_response_vectored_version, write_vectored_head_and_body, Http1WriteError,
};
pub use known_header::{classify_known_header, is_hop_by_hop_header, is_hop_by_hop_known, is_protected_connection_target, is_protected_forwarding_header, HeaderIndex, IndexedHeaderValuesIter, KnownHeader};
#[cfg(all(feature = "alloc", feature = "pool"))]
pub use pool::{
    AcquireOutcome, AltSvcPoolDecision, ConnectionPool, DialFinishOutcome, DialOutcome, MuxAcquireOutcome, MuxConnId, MuxConnState, MuxPoolStats, MuxReleaseOutcome, PoolConfig, PoolError, PoolKey, PoolKeyRef, PoolStats,
    ReuseOrder,
};
pub use priority::{sfv, ExtensiblePriority, Incremental, UploadComplete, UploadLength, UploadLimit, UploadOffset};
pub use range::{format_content_range, format_unsatisfied_content_range, parse_content_range, ContentRange, RangeError, ResolvedByteRange};
#[cfg(all(feature = "alloc", feature = "extensions"))]
pub use redirect::sanitize_redirect_headers;
#[doc(hidden)]
pub use sink::write_atomic;
#[cfg(feature = "alloc")]
pub use sink::BoundedVecSink;
pub use sink::{as_dyn_sink, ByteSink, DynSinkRef, SinkOverflow, SliceSink};
pub use trailer_allowlist::{TrailerAllowlist, TrailerAllowlistError, MAX_CUSTOM_ALLOWLIST};
pub use typed::{
    decode_combined, AcceptRanges, AccessControlAllowCredentials, AccessControlExposeHeaders, AccessControlMaxAge, CombinableTypedHeader, Connection, ContentLength, Expires, Host, IfModifiedSince, IfUnmodifiedSince,
    LastModified, Location, MaxForwards, ProxyAuthorization, Referer, Server, TransferEncoding, TypedHeader, TypedHeaderName, TypedInsertError, UserAgent,
};
pub(crate) use types::{is_connect_2xx, is_no_body_response};
pub use types::{ConnectionSignals, HeadMeta, Header, ParseError, ResponseFraming, SecureConfig, SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus, Span};
use validate::NameKind;
pub use validate::{
    h1_conn, is_forbidden_trailer_known, is_forbidden_trailer_name, validate_method, validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, validate_response_headers,
    FramingState,
};
#[doc(hidden)]
pub use validate::{matches_obfuscated_header, OBF_CONN, OBF_FRAMING, OBF_TRAILER};
#[doc(hidden)]
#[macro_export]
macro_rules! impl_error_display {
    ($ty:ty { $($var:ident => $msg:literal),+ $(,)? }) => {
        impl core::fmt::Display for $ty {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(match *self { $(Self::$var => $msg,)+ })
            }
        }
        impl core::error::Error for $ty {}
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! doc_err_enum {
        ($(#[$m:meta])* pub enum $name:ident { $($var:ident => $doc:literal, $msg:literal;)+ }) => { $(#[$m])* pub enum $name { $(#[doc = $doc] $var,)+ } $crate::impl_error_display!($name { $($var => $msg),+ }); };
        ($(#[$m:meta])* pub enum $name:ident { $($var:ident => $doc:literal;)+ }) => { $(#[$m])* pub enum $name { $(#[doc = $doc] $var,)+ } $crate::impl_error_display!($name { $($var => $doc),+ }); }; }
macro_rules! impl_from_sink_overflow {
    ($ty:ty => $var:ident) => {
        impl From<crate::SinkOverflow> for $ty {
            #[inline(always)]
            fn from(_: crate::SinkOverflow) -> Self {
                Self::$var
            }
        }
    };
}
pub(crate) use impl_from_sink_overflow;
macro_rules! const_setters {
    ($( $(#[$m:meta])* $fn_name:ident ($arg:ident : $ty:ty) => $field:ident = $val:expr ),+ $(,)?) => {
        $(
            $(#[$m])*
            #[inline]
            pub const fn $fn_name(mut self, $arg: $ty) -> Self {
                self.$field = $val;
                self
            }
        )+
    };
}
pub(crate) use const_setters;
#[doc(hidden)]
#[macro_export]
macro_rules! ensure {
    ($cond:expr, $err:expr) => {
        if !($cond) {
            return Err($err);
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! bail_if {
    ($cond:expr, $err:expr) => {
        if $cond {
            return Err($err);
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! ret_if {
    ($cond:expr) => {
        if $cond {
            return;
        }
    };
    ($cond:expr, $val:expr) => {
        if $cond {
            return $val;
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! cont_if {
    ($cond:expr) => {
        if $cond {
            continue;
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! brk_if {
    ($cond:expr) => {
        if $cond {
            break;
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! doc_struct {
    ($(#[$m:meta])* pub struct $name:ident $(<$lt:lifetime>)? { $($f:ident: $t:ty => $d:literal;)* }) => { $(#[$m])* pub struct $name $(<$lt>)? { $(#[doc = $d] pub $f: $t,)* } };
    ($(#[$meta:meta])* pub struct $name:ident $(<$lt:lifetime>)? { $($fdoc:literal => $fvis:vis $f:ident: $ft:ty),* $(,)? }) => { $(#[$meta])* pub struct $name $(<$lt>)? { $(#[doc = $fdoc] $fvis $f: $ft,)* } };
    ($(#[$meta:meta])* pub struct $name:ident [$($g:tt)+] { $($fdoc:literal => $fvis:vis $f:ident: $ft:ty),* $(,)? }) => { $(#[$meta])* pub struct $name <$($g)+> { $(#[doc = $fdoc] $fvis $f: $ft,)* } };
}
#[doc(hidden)]
#[macro_export]
macro_rules! doc_enum {
    ($(#[$m:meta])* pub enum $name:ident { $($v:ident $(($($t:ty),*))? => $d:literal;)* }) => {
        $(#[$m])*
        pub enum $name {
            $(#[doc = $d] $v $(($($t),*))?,)*
        }
    };
    (
        $(#[$meta:meta])*
        pub enum $name:ident $(<$lt:lifetime>)? {
            $($vdoc:literal => $(#[$vmeta:meta])* $var:ident $({ $($fdoc:literal => $f:ident: $ft:ty),* $(,)? })? $(($($tt:ty),*))?;)*
        }
    ) => {
        $(#[$meta])*
        pub enum $name $(<$lt>)? {
            $(#[doc = $vdoc] $(#[$vmeta])* $var $({ $(#[doc = $fdoc] $f: $ft,)* })? $(($($tt,)*))?,)*
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! pub_consts { ($($doc:literal => $name:ident: $ty:ty = $val:expr;)*) => { $(#[doc = $doc] pub const $name: $ty = $val;)* }; }
#[doc(hidden)]
#[macro_export]
macro_rules! impl_default {
    ($ty:ty => $expr:expr) => { impl Default for $ty { #[inline] fn default() -> Self { $expr } } };
    ($($ty:ty => $expr:expr;)+) => { $(impl Default for $ty { #[inline] fn default() -> Self { $expr } })+ };
}
#[doc(hidden)]
#[macro_export]
macro_rules! impl_from {
    ($from:ty => $to:ty: |$v:ident| $body:expr) => { impl From<$from> for $to { #[inline] fn from($v: $from) -> Self { $body } } };
    ($($from:ty => $to:ty: |$v:ident| $body:expr;)+) => { $(impl From<$from> for $to { #[inline] fn from($v: $from) -> Self { $body } })+ };
}
#[doc(hidden)]
#[macro_export]
macro_rules! doc_struct_enum {
    ($(#[$m:meta])* pub enum $name:ident $(<$lt:lifetime>)? { $($var:ident => $vdoc:literal { $($field:ident: $ty:ty => $fdoc:literal,)* })* }) => {
        $(#[$m])* pub enum $name $(<$lt>)? { $(#[doc = $vdoc] $var { $(#[doc = $fdoc] $field: $ty,)* },)* }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! pub_getters {
    () => {};
    ($(#[$a:meta])* const $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub const fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* const fn $name:ident $(<$lt:lifetime>)? ($($p:ident: $pt:ty),* $(,)?) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub const fn $name $(<$lt>)? ($($p: $pt),*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* fn $name:ident $(<$lt:lifetime>)? ($($p:ident: $pt:ty),* $(,)?) $(-> $ty:ty)? => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub fn $name $(<$lt>)? ($($p: $pt),*) $(-> $ty)? { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $name:ident (&mut $self:ident $(, $p:ident: $pt:ty)*) $(-> $ty:ty)? => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub fn $name (&mut $self $(, $p: $pt)*) $(-> $ty)? { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* const $name:ident ($self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub const fn $name ($self $(, $p: $pt)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $name:ident ($self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub fn $name ($self $(, $p: $pt)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* const fn $name:ident [$($g:tt)+] ($($params:tt)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub const fn $name <$($g)+> ($($params)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* fn $name:ident [$($g:tt)+] ($($params:tt)*) $(-> $ty:ty)? => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub fn $name <$($g)+> ($($params)*) $(-> $ty)? { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* const fn $name:ident ($($params:tt)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub const fn $name ($($params)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* fn $name:ident ($($params:tt)*) $(-> $ty:ty)? => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub fn $name ($($params)*) $(-> $ty)? { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => const $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub const fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => const $name:ident ($self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub const fn $name ($self $(, $p: $pt)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => $name:ident ($self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name ($self $(, $p: $pt)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => $name:ident (&mut $self:ident $(, $p:ident: $pt:ty)*) $(-> $ty:ty)? = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name (&mut $self $(, $p: $pt)*) $(-> $ty)? { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => const fn $name:ident [$($g:tt)+] ($($params:tt)*) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub const fn $name <$($g)+> ($($params)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    (#[inline(always)] $(#[$a:meta])* $doc:literal => fn $name:ident [$($g:tt)+] ($($params:tt)*) $(-> $ty:ty)? = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline(always)] pub fn $name <$($g)+> ($($params)*) $(-> $ty)? { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => fn $name:ident [$($g:tt)+] ($($params:tt)*) $(-> $ty:ty)? = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name <$($g)+> ($($params)*) $(-> $ty)? { $body }
        $crate::pub_getters!($($rest)*);
    };
    (#[inline(always)] $(#[$a:meta])* $doc:literal => const fn $name:ident ($($params:tt)*) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline(always)] pub const fn $name ($($params)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => const fn $name:ident ($($params:tt)*) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub const fn $name ($($params)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    (#[inline(always)] $(#[$a:meta])* $doc:literal => fn $name:ident ($($params:tt)*) $(-> $ty:ty)? = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline(always)] pub fn $name ($($params)*) $(-> $ty)? { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => fn $name:ident ($($params:tt)*) $(-> $ty:ty)? = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name ($($params)*) $(-> $ty)? { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => const fn $name:ident $(<$lt:lifetime>)? ($($p:ident: $pt:ty),* $(,)?) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub const fn $name $(<$lt>)? ($($p: $pt),*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => fn $name:ident $(<$lt:lifetime>)? ($($p:ident: $pt:ty),* $(,)?) $(-> $ty:ty)? = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name $(<$lt>)? ($($p: $pt),*) $(-> $ty)? { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => sink $name:ident (&$self:ident, $out:ident) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name<S: $crate::ByteSink + ?Sized>(&$self, $out: &mut S) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => sink $name:ident (&$self:ident, $p1:ident: $pt1:ty, $out:ident) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name<S: $crate::ByteSink + ?Sized>(&$self, $p1: $pt1, $out: &mut S) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => sink $name:ident (&$self:ident, $p1:ident: $pt1:ty, $p2:ident: $pt2:ty, $out:ident) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name<S: $crate::ByteSink + ?Sized>(&$self, $p1: $pt1, $p2: $pt2, $out: &mut S) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => sink fn $name:ident ($out:ident) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name<S: $crate::ByteSink + ?Sized>($out: &mut S) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => sink fn $name:ident ($p1:ident: $pt1:ty, $out:ident) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name<S: $crate::ByteSink + ?Sized>($p1: $pt1, $out: &mut S) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => sink fn $name:ident ($p1:ident: $pt1:ty, $p2:ident: $pt2:ty, $out:ident) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name<S: $crate::ByteSink + ?Sized>($p1: $pt1, $p2: $pt2, $out: &mut S) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $doc:literal => sink fn $name:ident ($p1:ident: $pt1:ty, $p2:ident: $pt2:ty, $p3:ident: $pt3:ty, $out:ident) -> $ty:ty = $body:expr; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* #[inline] pub fn $name<S: $crate::ByteSink + ?Sized>($p1: $pt1, $p2: $pt2, $p3: $pt3, $out: &mut S) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($($doc:literal => $vis:vis fn $name:ident(&$this:ident $(, $arg:ident: $aty:ty)*) -> $ret:ty { $($body:tt)* };)+) => { $(#[doc = $doc] #[inline] $vis fn $name(&$this $(, $arg: $aty)*) -> $ret { $($body)* })+ };
    ($($doc:literal => $vis:vis const fn $name:ident(&$this:ident $(, $arg:ident: $aty:ty)*) -> $ret:ty { $($body:tt)* };)+) => {
        $(#[doc = $doc] #[inline] $vis const fn $name(&$this $(, $arg: $aty)*) -> $ret { $($body)* })+
    };
    ($($doc:literal => $vis:vis fn $name:ident(&mut $this:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? { $($body:tt)* };)+) => {
        $(#[doc = $doc] #[inline] $vis fn $name(&mut $this $(, $arg: $aty)*) $(-> $ret)? { $($body)* })+
    };
}
/// Defines a protocol-specific streaming `CapsuleReader` wrapper around `crate::capsule::RawCapsuleReader`.
#[cfg(feature = "proto-h2-h3")]
#[doc(hidden)]
#[macro_export]
macro_rules! define_capsule_reader {
    ($doc:literal, $finish_doc:literal, $feed_doc:literal, $cap:ty, $err:ty, $trunc_err:expr, $map_err:path, $make_cap:path) => {
        #[doc = $doc]
        #[derive(Clone, Debug)]
        pub struct CapsuleReader {
            inner: $crate::capsule::RawCapsuleReader,
        }
        impl CapsuleReader {
            #[doc = "Creates a new [`CapsuleReader`] enforcing `max_capsule_len` bytes per capsule payload."]
            #[inline]
            pub const fn new(max_capsule_len: usize) -> Self {
                Self { inner: $crate::capsule::RawCapsuleReader::new(max_capsule_len) }
            }
            $crate::pub_getters! {
                #[inline] const max_capsule_len(&self) -> usize => self.inner.max_capsule_len(), "Returns the configured maximum capsule payload length in bytes.";
                #[inline] const is_empty(&self) -> bool => self.inner.is_empty(), "Returns `true` if no partial capsule header or payload bytes are currently buffered.";
                #[inline] buffered_len(&self) -> usize => self.inner.buffered_len(), "Returns the number of partial capsule bytes currently buffered awaiting completion.";
            }
            #[doc = $finish_doc]
            #[inline]
            pub const fn finish(&self) -> Result<(), $err> {
                if self.inner.is_empty() {
                    Ok(())
                } else {
                    Err($trunc_err)
                }
            }
            #[doc = "Resets all buffered partial capsule state."]
            #[inline]
            pub fn clear(&mut self) {
                self.inner.clear();
            }
            #[inline]
            pub(crate) fn set_max_capsule_len(&mut self, max_capsule_len: usize) {
                self.inner.set_max_capsule_len(max_capsule_len);
            }
            #[doc = $feed_doc]
            pub fn feed(&mut self, chunk: &[u8], mut on_capsule: impl FnMut($cap)) -> Result<usize, $err> {
                self.inner.feed(chunk, $map_err, |ty, payload| {
                    on_capsule($make_cap(ty, payload));
                    Ok(())
                })
            }
        }
    };
}
/// Canonical internal SWAR helpers shared across workspace crates.
#[doc(hidden)]
pub mod _swar {
    use super::read_le_u64;
    pub(crate) const fn pack8(s: &[u8], at: usize) -> u64 {
        let (mut w, mut i) = (0u64, 0usize);
        while i < 8 {
            if at + i < s.len() {
                w |= (s[at + i] as u64) << (8 * i);
            }
            i += 1;
        }
        w
    }
    const CL: (u64, u64) = (pack8(b"content-length", 0), pack8(b"content-length", 6));
    const TE: (u64, u64) = (pack8(b"transfer-encoding", 0), pack8(b"transfer-encoding", 9));
    pub(crate) const LOWER: u64 = 0x2020_2020_2020_2020;
    const H8: u64 = 0x8080_8080_8080_8080;
    static INTMAP_SEED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    static INTMAP_COUNTER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    #[doc = "Applies the SplitMix64 mixing finalizer (without the golden-ratio increment)."]
    #[inline(always)]
    pub const fn splitmix64_mix(mut x: u64) -> u64 {
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
    #[doc = "Returns a SWAR bitmask with bit 7 set in each lane of `w` equal to `c`."]
    #[inline(always)]
    pub const fn word_has_mask(w: u64, c: u8) -> u64 {
        let z = w ^ (c as u64 * 0x0101_0101_0101_0101);
        !(((z & 0x7f7f_7f7f_7f7f_7f7f).wrapping_add(0x7f7f_7f7f_7f7f_7f7f)) | z) & H8
    }
    #[doc = "Returns a 4-byte SWAR bitmask with bit 7 set in each lane of `w` equal to `c`."]
    #[inline(always)]
    pub const fn word_has_mask4(w: u32, c: u8) -> u32 {
        let z = w ^ (c as u32 * 0x0101_0101);
        !(((z & 0x7f7f_7f7f).wrapping_add(0x7f7f_7f7f)) | z) & 0x8080_8080
    }
    #[doc = "Returns `true` when `n` is ASCII case-insensitively `\"content-length\"`."]
    #[inline(always)]
    pub fn is_content_length_14(n: &[u8]) -> bool {
        let Ok(b) = <&[u8; 14]>::try_from(n) else {
            return false;
        };
        let (w0, w1) = (u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]), u64::from_le_bytes([b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13]]));
        (((w0 | 0x0020_2020_2020_2020) ^ CL.0) | ((w1 | 0x2020_2020_2020_0020) ^ CL.1)) == 0
    }
    crate::pub_getters! {
        #[inline(always)] fn validate_token_name(name: &[u8]) -> Option<bool> =>
            if name.is_empty() { None } else { super::tchar_name_valid_no_us(name).ok() }, "Validates a non-empty RFC 9110 `tchar` header/trailer name, returning `Some(has_underscore)`.";
        #[inline(always)] fn split_byte_swar(s: &[u8], delim: u8) -> (&[u8], Option<&[u8]>) =>
            match find_byte_swar(s, delim) { Some(p) => (&s[..p], Some(&s[p + 1..])), None => (s, None), }, "Splits `s` on the first `delim` byte using SWAR 8-byte scanning.";
        #[inline(always)] const fn is_val_byte(b: u8, relaxed: bool) -> bool =>
            if relaxed { b != 0 && b != b'\r' && b != b'\n' } else { !is_ctl_byte(b) }, "Returns `true` when `b` is a valid HTTP/1.x field-value byte (strict RFC 9110 or relaxed non-NUL/CR/LF).";
        #[inline] fn finish_short_secure_headers(buf: &[u8], hdrs: &[super::Header], host: Option<super::Span>, code: Option<u16>, g: &super::SecureConfig) -> Option<super::SecureMetadata> =>
            super::validate::finish_short_secure_headers(buf, hdrs, host, code, g), "Validates short HTTP/1.x fast-path security headers (`Connection`, `Content-Length`) via the canonical framing validator.";
        #[inline(always)] const fn no_body_status(code: u16) -> bool => super::types::no_body_status(code), "Returns `true` if HTTP status `code` never carries a message body (`1xx`, `204`, `304`).";
        #[inline(always)] const fn splitmix64(x: u64) -> u64 => splitmix64_mix(x.wrapping_add(0x9e37_79b9_7f4a_7c15)), "Applies one SplitMix64 step (golden-ratio increment followed by [`splitmix64_mix`]).";
        #[inline(always)] fn find_byte_from_swar(s: &[u8], start: usize, needle: u8) -> Option<usize> =>
            find_byte_swar(s.get(start..)?, needle).map(|p| start + p), "Finds the first occurrence of `needle` in `s` at or after `start` using 8-byte SWAR scanning.";
        #[inline(always)] fn find_colon_swar(s: &[u8], start: usize) -> Option<usize> => find_byte_from_swar(s, start, b':'), "Finds the first `':'` byte in `s` at or after `start` using 8-byte SWAR scanning.";
        #[inline(always)] const fn is_host_w4(w4_lower: u32) -> bool => w4_lower == u32::from_le_bytes(*b"host"), "Returns `true` when lowercase 4-byte little-endian `w4_lower` equals `\"host\"`.";
        #[inline(always)] const fn swar_bad_alnum8(w: u64) -> u64 =>
            (w | (swar_out8(w | LOWER, b'a', b'z') & swar_out8(w, b'0', b'9') & !word_has_mask(w, b'-'))) & H8, "Returns a SWAR bitmask with bit 7 set in each byte of `w` that is not ASCII `[A-Za-z0-9-]`.";
        #[inline(always)] fn eq_ascii_4(s: &[u8], off: usize, lower4: &[u8; 4]) -> bool =>
            (super::read_le_u32(s, off) | 0x2020_2020) == u32::from_le_bytes(*lower4), "Returns `true` if the 4 bytes at `s[off..off + 4]` ASCII case-insensitively equal `lower4`.";
        #[inline(always)] fn eq_ascii_8(s: &[u8], off: usize, lower8: &[u8; 8]) -> bool =>
            (read_le_u64(s, off) | LOWER) == pack8(lower8, 0), "Returns `true` if the 8 bytes at `s[off..off + 8]` ASCII case-insensitively equal `lower8`.";
        #[inline(always)] fn scan_quoted_end(s: &[u8], i: usize) -> Option<usize> =>
            scan_quoted_checked(s, i, is_ctl_byte, (), ()).ok().map(|(_, e, _)| e - 1), "Scans an RFC 9110 quoted-string body starting at `i`, returning the index of the closing `\"`.";
        #[inline(always)] "Formats `v` as ASCII decimal into `out`." =>
            fn write_u64_sink[S: super::ByteSink + ?Sized](v: u64, out: &mut S) -> Result<(), super::SinkOverflow> = super::write_dec_sink(v, false, out);
        #[inline(always)] const fn is_ctl_byte(b: u8) -> bool => (b < 0x20 && b != b'\t') || b == 0x7f, "Returns `true` when `b` is a forbidden RFC 9110 control byte (`< 0x20` except `\\t`, or `0x7F`).";
        #[inline(always)] fn eq_ascii_ci(a: &[u8], b: &[u8]) -> bool => super::eq_ascii_ci_fast(a, b), "ASCII case-insensitive byte-slice equality using 8-byte SWAR.";
        #[inline(always)] fn eq_ascii_ci_no_delim(a: &[u8], b: &[u8]) -> bool =>
            super::eq_ascii_ci_fast_ex::<true>(a, b), "ASCII case-insensitive byte-slice equality using 8-byte SWAR, additionally rejecting `':'`, `'\\r'`, or `'\\n'` in the matched bytes.";
        #[inline(always)] "Returns `true` when `b[off..off + 10]` is ASCII case-insensitively `\"connection\"`." =>
            fn is_connection_10(b: &[u8], off: usize) -> bool = off + 10 <= b.len()
                && (read_le_u64(b, off) | LOWER) == u64::from_le_bytes(*b"connecti")
                && (super::read_le_u16(b, off + 8) | 0x2020) == u16::from_le_bytes(*b"on");
        #[inline(always)] "Returns `true` when `b[off..off + 10]` is ASCII case-insensitively `\"keep-alive\"`." =>
            fn is_keep_alive_10(b: &[u8], off: usize) -> bool = off + 10 <= b.len()
                && (read_le_u64(b, off) | 0x2020_2000_2020_2020) == u64::from_le_bytes(*b"keep-ali")
                && (super::read_le_u16(b, off + 8) | 0x2020) == u16::from_le_bytes(*b"ve");
    }
    #[doc = "Returns the decimal digit count of `n` in O(1) time."]
    #[inline(always)]
    pub const fn u64_dec_len(n: u64) -> u64 {
        let t = ((64 - (n | 1).leading_zeros()) as usize * 1233) >> 12;
        (t + (n >= pow10_const(t)) as usize) as u64
    }
    #[doc = "Skips ASCII OWS (`' '` / `'\\t'`) starting at `i`."]
    #[inline(always)]
    pub fn skip_ows(s: &[u8], mut i: usize) -> usize {
        while i < s.len() && matches!(s[i], b' ' | b'\t') {
            i += 1;
        }
        i
    }
    #[doc = "Skips ASCII OWS (`' '` / `'\\t'`) and `sep` bytes starting at `i`."]
    #[inline(always)]
    pub fn skip_ows_sep(s: &[u8], mut i: usize, sep: u8) -> usize {
        while i < s.len() && (s[i] == b' ' || s[i] == b'\t' || s[i] == sep) {
            i += 1;
        }
        i
    }
    #[doc = "Formats `v` as ASCII decimal into `dst`, returning the number of bytes written or `None` if `dst` is too small."]
    #[inline(always)]
    pub fn write_u64_slice(v: u64, dst: &mut [u8]) -> Option<usize> {
        let n = u64_dec_len_rt(v);
        super::fmt_u64_back(v, dst.get_mut(..n)?);
        Some(n)
    }
    /// Returns `true` when `n` is ASCII case-insensitively `"transfer-encoding"`.
    #[inline(always)]
    pub fn is_transfer_encoding_17(n: &[u8]) -> bool {
        let Ok(b) = <&[u8; 17]>::try_from(n) else {
            return false;
        };
        let (w0, w1) = (u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]), u64::from_le_bytes([b[9], b[10], b[11], b[12], b[13], b[14], b[15], b[16]]));
        (((w0 | LOWER) ^ TE.0) | ((w1 | LOWER) ^ TE.1) | u64::from(b[8] ^ b'-')) == 0
    }
    #[inline(always)]
    const fn read_le_u32_const(s: &[u8], off: usize) -> u32 {
        if off + 4 <= s.len() {
            u32::from_le_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
        } else {
            0
        }
    }
    #[inline(always)]
    const fn read_le_u64_const(s: &[u8], off: usize) -> u64 {
        if off + 8 <= s.len() {
            u64::from_le_bytes([s[off], s[off + 1], s[off + 2], s[off + 3], s[off + 4], s[off + 5], s[off + 6], s[off + 7]])
        } else {
            0
        }
    }
    #[inline(always)]
    fn has_ascii_upper16(c: &[u8; 16]) -> bool {
        super::is_nonzero16(super::map_bytes(c, |b| 1u8.saturating_sub(b.wrapping_sub(b'A').saturating_sub(25))))
    }
    #[inline(always)]
    pub(crate) const fn swar_out8(w: u64, lo: u8, hi: u8) -> u64 {
        const B: u64 = 0x0101_0101_0101_0101;
        !((w | H8).wrapping_sub(lo as u64 * B)) | w.wrapping_add((127 - hi) as u64 * B)
    }
    #[inline(always)]
    pub(crate) const fn swar_out4(w: u32, lo: u8, hi: u8) -> u32 {
        const B: u32 = 0x0101_0101;
        !((w | 0x8080_8080).wrapping_sub(lo as u32 * B)) | w.wrapping_add((127 - hi) as u32 * B)
    }
    #[inline(always)]
    pub(crate) fn u64_dec_len_rt(n: u64) -> usize {
        let t = ((64 - (n | 1).leading_zeros()) as usize * 1233) >> 12;
        t + (n >= P10[t]) as usize
    }
    #[doc = "Computes a fast 64-bit keyed hash over `bytes` (16-byte stride, optionally ASCII-lowercased when `LOWER_CASE` is `true`)."]
    #[inline(always)]
    pub const fn hash_bytes_wy<const LOWER_CASE: bool>(bytes: &[u8], seed: u64) -> u64 {
        const K0: u64 = 0xa076_1d64_78bd_642f;
        const K1: u64 = 0xe703_7ed1_a0b4_28db;
        let (mask64, mask32, mask8, len, mut h) = (if LOWER_CASE { LOWER } else { 0 }, if LOWER_CASE { 0x2020_2020u32 } else { 0 }, if LOWER_CASE { 0x20u8 } else { 0 }, bytes.len(), seed ^ K0);
        let (a, b) = if len >= 8 {
            if len <= 16 {
                (read_le_u64_const(bytes, 0) | mask64, read_le_u64_const(bytes, len - 8) | mask64)
            } else {
                let mut i = 0;
                while i + 16 <= len {
                    h = super::wymix((read_le_u64_const(bytes, i) | mask64) ^ h, (read_le_u64_const(bytes, i + 8) | mask64) ^ K1);
                    i += 16;
                }
                (read_le_u64_const(bytes, len - 16) | mask64, read_le_u64_const(bytes, len - 8) | mask64)
            }
        } else if len >= 4 {
            ((read_le_u32_const(bytes, 0) | mask32) as u64, (read_le_u32_const(bytes, len - 4) | mask32) as u64)
        } else if len > 0 {
            ((((bytes[0] | mask8) as u64) << 16) | (((bytes[len >> 1] | mask8) as u64) << 8) | ((bytes[len - 1] | mask8) as u64), 0)
        } else {
            (0, 0)
        };
        super::wymix(super::wymix(a ^ h, b ^ K1) ^ (len as u64).wrapping_mul(K0), K0 ^ seed)
    }
    /// Mixes caller-supplied CSPRNG/TRNG entropy into the global internal hash-table seed state.
    ///
    /// Under the default `std` feature, `marbhttp-header-secure` automatically seeds internal
    /// open-addressed hash tables from OS-backed `std::collections::hash_map::RandomState`.
    /// In `#![no_std]` deployments without ASLR (such as bare-metal or embedded targets),
    /// fallback seeding relies only on stack/static addresses and an atomic counter, which may
    /// be predictable across boots. Call this function once during startup (and optionally again
    /// to re-seed) with 64 bits of hardware TRNG or CSPRNG entropy before parsing untrusted HTTP
    /// traffic to harden internal lookup tables against HashDoS key-prediction attacks.
    ///
    /// Multiple calls atomically mix additional entropy into the existing state via `splitmix64`
    /// without discarding previously mixed entropy or OS entropy.
    ///
    /// ```
    /// marbhttp_header_secure::seed_intmap_entropy(0x0123_4567_89ab_cdef);
    /// ```
    #[cold]
    #[inline(never)]
    pub fn seed_intmap_entropy(entropy: u64) {
        use core::sync::atomic::Ordering;
        let mixed = splitmix64(entropy ^ 0x9e37_79b9_7f4a_7c15);
        #[cfg(feature = "std")]
        let os_mix = {
            use core::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u64(mixed);
            h.finish()
        };
        #[cfg(not(feature = "std"))]
        let os_mix = 0u64;
        let mut prev = INTMAP_SEED.load(Ordering::Relaxed);
        loop {
            let base = if prev == 0 { os_mix } else { prev };
            let next = splitmix64(base ^ mixed) | 1;
            match INTMAP_SEED.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(cur) => prev = cur,
            }
        }
    }
    /// Returns a fresh per-instance randomized hash seed for open-addressed tables.
    #[doc(hidden)]
    #[cold]
    #[inline(never)]
    pub fn next_intmap_seed() -> u64 {
        use core::sync::atomic::Ordering;
        let (call_ctr, prev) = (INTMAP_COUNTER.fetch_add(1, Ordering::Relaxed), INTMAP_SEED.load(Ordering::Relaxed));
        let (stack_addr, static_addr) = (core::ptr::from_ref(&prev).addr() as u64, core::ptr::from_ref(&INTMAP_SEED).addr() as u64);
        if prev == 0 {
            let entropy = splitmix64(0x243f_6a88_85a3_08d3u64 ^ stack_addr) ^ splitmix64(static_addr.rotate_left(17) ^ call_ctr);
            #[cfg(feature = "std")]
            let entropy = {
                use core::hash::{BuildHasher, Hasher};
                let mut h = std::collections::hash_map::RandomState::new().build_hasher();
                h.write_u64(entropy);
                entropy ^ h.finish()
            };
            let _ = INTMAP_SEED.compare_exchange(0, splitmix64(entropy) | 1, Ordering::Relaxed, Ordering::Relaxed);
        }
        let state = INTMAP_SEED.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        splitmix64(state ^ splitmix64(call_ctr ^ stack_addr.rotate_left(23) ^ static_addr.rotate_right(11))) | 1
    }
    #[doc = "Lowercase ASCII hexadecimal digit lookup table."]
    pub const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    #[doc = "Static lowercase ASCII hexadecimal digit lookup table (64-byte aligned)."]
    pub static HEX_LOWER_STATIC: super::Aligned64<[u8; 16]> = super::Aligned64(*HEX_LOWER);
    #[doc = "Uppercase ASCII hexadecimal digit lookup table."]
    pub const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    #[doc = "Static uppercase ASCII hexadecimal digit lookup table (64-byte aligned)."]
    pub static HEX_UPPER_STATIC: super::Aligned64<[u8; 16]> = super::Aligned64(*HEX_UPPER);
    #[doc = "Static two-digit ASCII decimal pair lookup table (`\"00\"..=\"99\"`, 64-byte aligned)."]
    pub static DEC_PAIRS_STATIC: super::Aligned64<[u8; 200]> = super::Aligned64(*super::DEC_PAIRS);
    #[doc = "Shared static FIPS 180-4 SHA-256 round constants."]
    pub use super::sig_crypto::SHA256_K;
    #[doc = "Shared static FIPS 180-4 SHA-512 round constants."]
    pub use super::sig_crypto::SHA512_K;
    #[doc = "Returns `true` if `s` contains any ASCII uppercase letter (`A..=Z`) using 16-byte SIMD / 8-byte SWAR."]
    #[inline(always)]
    pub fn has_ascii_upper(s: &[u8]) -> bool {
        let len = s.len();
        if len >= 16 {
            let (chunks, rem) = s.as_chunks::<16>();
            for c in chunks {
                crate::ret_if!(has_ascii_upper16(c), true);
            }
            return !rem.is_empty() && has_ascii_upper16(super::chunk16(s, len - 16));
        }
        let (chunks, rem) = s.as_chunks::<8>();
        for &c in chunks {
            let w = u64::from_ne_bytes(c);
            let lo = w & 0x7f7f_7f7f_7f7f_7f7f;
            crate::ret_if!((lo.wrapping_add(0x3f3f_3f3f_3f3f_3f3f) & !lo.wrapping_add(0x2525_2525_2525_2525) & !w & H8) != 0, true);
        }
        rem.iter().any(u8::is_ascii_uppercase)
    }
    #[doc = "Copies `src` into `dst[..src.len()]`, lowercasing ASCII `A..=Z` using 16-byte SIMD / 8-byte SWAR."]
    #[inline(always)]
    pub fn copy_lower_ascii_swar(dst: &mut [u8], src: &[u8]) {
        let (dst_chunks16, dst_tail16) = dst[..src.len()].as_chunks_mut::<16>();
        let (src_chunks16, src_tail16) = src.as_chunks::<16>();
        for (dc, &sc) in dst_chunks16.iter_mut().zip(src_chunks16) {
            for i in 0..16 {
                let b = sc[i];
                let is_upper = 1u8.saturating_sub(b.wrapping_sub(b'A').saturating_sub(25));
                dc[i] = b | (is_upper << 5);
            }
        }
        let (dst_chunks, dst_rem) = dst_tail16.as_chunks_mut::<8>();
        let (src_chunks, src_rem) = src_tail16.as_chunks::<8>();
        for (dc, &sc) in dst_chunks.iter_mut().zip(src_chunks) {
            let w = u64::from_ne_bytes(sc);
            let lo = w & 0x7f7f_7f7f_7f7f_7f7f;
            let upper = lo.wrapping_add(0x3f3f_3f3f_3f3f_3f3f) & !lo.wrapping_add(0x2525_2525_2525_2525) & !w & H8;
            *dc = (w | (upper >> 2)).to_ne_bytes();
        }
        for (d, &b) in dst_rem.iter_mut().zip(src_rem) {
            *d = b.to_ascii_lowercase();
        }
    }
    #[doc = "Scans an RFC 9110 `tchar` token starting at `i` using 8-byte SWAR + `TCHAR_LUT`, returning the index of the first non-`tchar` byte."]
    #[inline]
    pub fn scan_token_end(input: &[u8], mut i: usize) -> usize {
        while i + 8 <= input.len() && swar_bad_alnum8(read_le_u64(input, i)) == 0 {
            i += 8;
        }
        while i < input.len() && super::is_tchar_byte(input[i]) {
            i += 1;
        }
        i
    }
    #[doc = "Finds the first non-`etagc` byte (or closing `\"`) starting at `i` using 8-byte SWAR."]
    #[inline(always)]
    pub fn find_etag_stop(b: &[u8], mut i: usize) -> Option<usize> {
        let len = b.len();
        while i + 8 <= len {
            let w = read_le_u64(b, i);
            let bad = (w.wrapping_sub(0x2121_2121_2121_2121) & !w & H8) | word_has_mask(w, b'"') | word_has_mask(w, 0x7f);
            crate::ret_if!(bad != 0, Some(i + ((bad.trailing_zeros() as usize) >> 3)));
            i += 8;
        }
        while i < len {
            crate::ret_if!(b[i] == b'"' || b[i] < 0x21 || b[i] == 0x7f, Some(i));
            i += 1;
        }
        None
    }
    #[doc = "Finds the first occurrence of `needle` in `s` using 8-byte SWAR scanning."]
    #[inline(always)]
    pub fn find_byte_swar(s: &[u8], needle: u8) -> Option<usize> {
        let (chunks, tail) = s.as_chunks::<8>();
        for (ci, &chunk) in chunks.iter().enumerate() {
            let m = word_has_mask(u64::from_le_bytes(chunk), needle);
            crate::ret_if!(m != 0, Some((ci << 3) + (m.trailing_zeros() >> 3) as usize));
        }
        let base = chunks.len() << 3;
        for (ti, &b) in tail.iter().enumerate() {
            crate::ret_if!(b == needle, Some(base + ti));
        }
        None
    }
    #[doc = "Finds the first `'\\r'` or `'\\n'` byte in `s` at or after `start` using 8-byte SWAR scanning."]
    #[inline(always)]
    pub fn find_eol_swar(s: &[u8], start: usize) -> Option<usize> {
        let rem = s.get(start..)?;
        let (chunks, tail) = rem.as_chunks::<8>();
        for (ci, &chunk) in chunks.iter().enumerate() {
            let w = u64::from_le_bytes(chunk);
            let m = word_has_mask(w, b'\r') | word_has_mask(w, b'\n');
            crate::ret_if!(m != 0, Some(start + (ci << 3) + (m.trailing_zeros() >> 3) as usize));
        }
        let base = start + (chunks.len() << 3);
        for (ti, &b) in tail.iter().enumerate() {
            crate::ret_if!(b == b'\r' || b == b'\n', Some(base + ti));
        }
        None
    }
    #[doc = "Canonical bitmask of request security header name lengths (6, 7, 10, 14, 15, 17)."]
    pub const SEC_LEN_MASK_REQ: u64 = super::validate::SEC_LEN_MASK_REQ as u64;
    #[doc = "Canonical bitmask of response security header name lengths (7, 10, 14, 17)."]
    pub const SEC_LEN_MASK_RESP: u64 = super::validate::SEC_LEN_MASK_RESP as u64;
    #[doc = "Returns `true` if a header name of length `len` starting with `first_byte` could match any HTTP/1.x security/framing header."]
    #[inline(always)]
    pub const fn maybe_security_header_first(len: usize, first_byte: u8) -> bool {
        crate::ret_if!(len > 17, false);
        let f = first_byte | 0x20;
        let expected = match len {
            4 => b'h',
            6 => b'e',
            7 => b'u',
            10 | 14 => b'c',
            17 => b't',
            _ => 0,
        };
        (f == expected) | ((len == 14) & (f == b'h'))
    }
    static P10: super::Aligned64<[u64; 20]> = super::Aligned64([
        0,
        10,
        100,
        1_000,
        10_000,
        100_000,
        1_000_000,
        10_000_000,
        100_000_000,
        1_000_000_000,
        10_000_000_000,
        100_000_000_000,
        1_000_000_000_000,
        10_000_000_000_000,
        100_000_000_000_000,
        1_000_000_000_000_000,
        10_000_000_000_000_000,
        100_000_000_000_000_000,
        1_000_000_000_000_000_000,
        10_000_000_000_000_000_000,
    ]);
    #[inline(always)]
    const fn pow10_const(t: usize) -> u64 {
        crate::ret_if!(t == 0, 0);
        let (mut p, mut i) = (1u64, 0usize);
        while i < t {
            p *= 10;
            i += 1;
        }
        p
    }
    #[doc = "Scans from `start` to the next unquoted `,` or end of `s`, skipping RFC 9110 quoted-strings."]
    #[inline]
    pub(crate) fn scan_comma_outside_quotes(s: &[u8], mut i: usize) -> Option<usize> {
        let len = s.len();
        while i < len {
            let mut k = i;
            while k + 8 <= len {
                let w = read_le_u64(s, k);
                let m = word_has_mask(w, b',') | word_has_mask(w, b'"');
                if m != 0 {
                    k += (m.trailing_zeros() as usize) >> 3;
                    break;
                }
                k += 8;
            }
            while k < len && s[k] != b',' && s[k] != b'"' {
                k += 1;
            }
            i = k;
            brk_if!(i >= len || s[i] == b',');
            i = scan_quoted_end(s, i + 1)? + 1;
        }
        Some(i)
    }
    #[doc = "Scans an RFC 9110 quoted-string body starting at `start` (after opening `\"`), returning `(inner, next_pos, had_escapes)`."]
    #[inline]
    pub fn scan_quoted_checked<E: Copy>(s: &[u8], start: usize, bad: impl Fn(u8) -> bool, ctl_err: E, syn_err: E) -> Result<(&[u8], usize, bool), E> {
        let (mut i, mut esc) = (start, false);
        loop {
            i = super::scan_clean_quoted(s, i);
            let &b = s.get(i).ok_or(syn_err)?;
            if b == b'"' {
                return Ok((&s[start..i], i + 1, esc));
            } else if b == b'\\' {
                let &c = s.get(i + 1).ok_or(syn_err)?;
                bail_if!(bad(c), ctl_err);
                (esc, i) = (true, i + 2);
            } else {
                bail_if!(bad(b), ctl_err);
                i += 1;
            }
        }
    }
    #[doc = "Returns `true` if `m` is one of the 9 standard RFC 9110 / RFC 5789 HTTP methods."]
    #[inline(always)]
    pub fn is_standard_method(m: &[u8]) -> bool {
        match m.len() {
            3 => m == b"GET" || m == b"PUT",
            4 => matches!(super::read_le_u32(m, 0), w if w == u32::from_le_bytes(*b"POST") || w == u32::from_le_bytes(*b"HEAD")),
            5 => m == b"PATCH" || m == b"TRACE",
            6 => m == b"DELETE",
            7 => m == b"OPTIONS" || m == b"CONNECT",
            _ => false,
        }
    }
    #[doc = "Validates a comma-separated `Transfer-Encoding` list, returning `Some(ends_with_chunked)`."]
    #[inline]
    pub fn te_list_line(value: &[u8]) -> Option<bool> {
        crate::ret_if!(value.is_empty(), None);
        let (mut last_chunked, mut cnt) = (false, 0usize);
        for p in value.split(|&b| b == b',') {
            let t = super::trim_ows(p);
            crate::ret_if!(t.is_empty() || !super::tchar_name_valid(t), None);
            let is_c = super::eq_ascii_ci_fast(t, b"chunked");
            cnt += usize::from(is_c);
            last_chunked = is_c;
        }
        (cnt == 0 || (cnt == 1 && last_chunked)).then_some(last_chunked)
    }
    #[doc = "Shared 256-entry character classification bitflags table (low 2 bits encode RFC 3986 pchar class)."]
    pub const CHAR_FLAGS_CONST: [u16; 256] = super::CHAR_FLAGS_CONST;
    #[doc = "Static 256-entry character classification bitflags table (64-byte aligned; low 2 bits encode RFC 3986 pchar class)."]
    pub static CHAR_FLAGS: super::Aligned64<[u16; 256]> = super::Aligned64(super::CHAR_FLAGS_CONST);
}
/// Canonical internal RFC 9112 §7.1 chunk-size and chunk-extension parser shared across workspace crates.
#[doc(hidden)]
pub mod _chunk {
    use super::{_swar, hex_nibble, is_tchar_byte};
    /// Malformed RFC 9112 §7.1 chunk-size or chunk-extension syntax.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct InvalidChunkSize;
    impl core::fmt::Display for InvalidChunkSize {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("invalid chunk size")
        }
    }
    impl core::error::Error for InvalidChunkSize {}
    /// Validates an optional RFC 9112 §7.1.1 chunk-ext sequence starting at `i` in `s`, returning `Ok(Some(eol_pos))` on complete extension, `Ok(None)` if truncated, or `Err(InvalidChunkSize)` if invalid.
    #[inline(never)]
    pub fn validate_chunk_ext(s: &[u8], mut i: usize, max_ext: Option<usize>) -> Result<Option<usize>, InvalidChunkSize> {
        let total = s.len();
        if i >= total {
            return Ok(None);
        } else if matches!(s[i], b'\r' | b'\n') {
            return Ok(Some(i));
        }
        if matches!(s[i], b' ' | b'\t') {
            i = _swar::skip_ows(&s[..max_ext.map_or(total, |m| total.min(i.saturating_add(m)))], i);
            crate::ret_if!(i >= total, Ok(None));
        }
        ensure!(s[i] == b';', InvalidChunkSize);
        let lim = max_ext.map_or(total, |m| total.min((i + 1).saturating_add(m)));
        let nb = |p| {
            if p < lim {
                Ok(Some(s[p]))
            } else if p >= total {
                Ok(None)
            } else {
                Err(InvalidChunkSize)
            }
        };
        let scan = |p: &mut usize, pred: fn(u8) -> bool| -> Result<bool, InvalidChunkSize> {
            let st = *p;
            while *p < lim && pred(s[*p]) {
                *p += 1;
            }
            ensure!(!(*p >= lim && *p < total && pred(s[*p])), InvalidChunkSize);
            Ok(*p > st)
        };
        let bws = |p: &mut usize| scan(p, |c| matches!(c, b' ' | b'\t'));
        let tok = |p: &mut usize| -> Result<Option<()>, InvalidChunkSize> {
            if scan(p, is_tchar_byte)? {
                Ok(Some(()))
            } else if nb(*p)?.is_none() {
                Ok(None)
            } else {
                Err(InvalidChunkSize)
            }
        };
        let mut pos = i;
        loop {
            pos += 1;
            bws(&mut pos)?;
            crate::ret_if!(tok(&mut pos)?.is_none(), Ok(None));
            let mut had = bws(&mut pos)?;
            let b = if pos < total && matches!(s[pos], b'\r' | b'\n') {
                s[pos]
            } else {
                let Some(c) = nb(pos)? else {
                    return Ok(None);
                };
                c
            };
            if b == b'=' {
                pos += 1;
                bws(&mut pos)?;
                let Some(v0) = nb(pos)? else {
                    return Ok(None);
                };
                if v0 == b'"' {
                    pos += 1;
                    loop {
                        let Some(q) = nb(pos)? else {
                            return Ok(None);
                        };
                        pos += 1;
                        brk_if!(q == b'"');
                        let c = if q == b'\\' {
                            let Some(e) = nb(pos)? else {
                                return Ok(None);
                            };
                            pos += 1;
                            e
                        } else {
                            q
                        };
                        ensure!(!_swar::is_ctl_byte(c), InvalidChunkSize);
                    }
                } else if tok(&mut pos)?.is_none() {
                    return Ok(None);
                }
                had = bws(&mut pos)?;
            }
            match s.get(pos) {
                None => return Ok(None),
                Some(b';') if pos < lim => continue,
                Some(b'\r' | b'\n') if !had => return Ok(Some(pos)),
                _ => return Err(InvalidChunkSize),
            }
        }
    }
    /// Parses an RFC 9112 §7.1 chunk-size line (`hex[;ext]\r\n`), returning `Ok(Some((consumed, size)))`, `Ok(None)` if incomplete, or `Err(InvalidChunkSize)` if invalid.
    #[inline]
    pub fn parse_chunk_size(buf: &[u8], max_ext: Option<usize>) -> Result<Option<(usize, u64)>, InvalidChunkSize> {
        let (len, mut pos, mut size) = (buf.len(), 0usize, 0u64);
        while pos < len.min(16) {
            let d = hex_nibble(buf[pos]);
            brk_if!(d == 0xFF);
            size = (size << 4) | (d as u64);
            pos += 1;
        }
        crate::ret_if!(pos >= len, Ok(None));
        ensure!(pos != 0 && !(pos == 16 && hex_nibble(buf[pos]) != 0xFF), InvalidChunkSize);
        crate::ret_if!(pos + 1 < len && buf[pos] == b'\r' && buf[pos + 1] == b'\n', Ok(Some((pos + 2, size))));
        if buf[pos] != b'\r' {
            pos = match validate_chunk_ext(buf, pos, max_ext)? {
                Some(p) if buf[p] == b'\r' => p,
                None => return Ok(None),
                _ => return Err(InvalidChunkSize),
            };
        }
        match buf.get(pos + 1) {
            None => Ok(None),
            Some(b'\n') => Ok(Some((pos + 2, size))),
            Some(_) => Err(InvalidChunkSize),
        }
    }
}
pub(crate) use _swar::{
    eq_ascii_4, eq_ascii_8, hash_bytes_wy, is_ctl_byte, is_standard_method, scan_quoted_checked, skip_ows, skip_ows_sep, split_byte_swar, swar_bad_alnum8, swar_out4, swar_out8, te_list_line, write_u64_sink, CHAR_FLAGS,
};
#[inline(always)]
pub(crate) fn read_le_u16(s: &[u8], off: usize) -> u16 {
    s.get(off..).and_then(<[u8]>::first_chunk::<2>).map_or(0, |&c| u16::from_le_bytes(c))
}
#[inline(always)]
pub(crate) fn read_le_u32(s: &[u8], off: usize) -> u32 {
    s.get(off..).and_then(<[u8]>::first_chunk::<4>).map_or(0, |&c| u32::from_le_bytes(c))
}
#[inline(always)]
pub(crate) fn read_le_u64(s: &[u8], off: usize) -> u64 {
    s.get(off..).and_then(<[u8]>::first_chunk::<8>).map_or(0, |&c| u64::from_le_bytes(c))
}
#[inline(always)]
pub(crate) fn map_bytes<const N: usize>(chunk: &[u8; N], f: impl Fn(u8) -> u8) -> [u8; N] {
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = f(chunk[i]);
    }
    out
}
#[inline(always)]
pub(crate) fn bad_b64_16(c: &[u8; 16]) -> [u8; 16] {
    map_bytes(c, |b| (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'0').saturating_sub(9)).min(b ^ b'+').min(b ^ b'/'))
}
#[inline(always)]
pub(crate) fn chunk16(s: &[u8], off: usize) -> &[u8; 16] {
    s.get(off..).and_then(<[u8]>::first_chunk::<16>).unwrap_or(&[0u8; 16])
}
#[inline(always)]
pub(crate) fn is_nonzero16(a: [u8; 16]) -> bool {
    u128::from_ne_bytes(a) != 0
}
#[inline(always)]
pub(crate) fn zip_bytes16(a: [u8; 16], b: [u8; 16], f: impl Fn(u8, u8) -> u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = f(a[i], b[i]);
    }
    out
}
#[inline(always)]
pub(crate) fn or16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
    zip_bytes16(a, b, |x, y| x | y)
}
#[inline(always)]
pub(crate) fn masked_nonzero16(a: [u8; 16], len: usize) -> bool {
    len != 0 && (u128::from_le_bytes(a) & (u128::MAX >> (128 - (len << 3)))) != 0
}
#[inline(always)]
pub(crate) fn eq_ascii_7(s: &[u8], a: &[u8; 4], b: &[u8; 4]) -> bool {
    s.len() == 7 && (((read_le_u32(s, 0) | 0x2020_2020) ^ u32::from_le_bytes(*a)) | ((read_le_u32(s, 3) | 0x2020_2020) ^ u32::from_le_bytes(*b))) == 0
}
#[inline(always)]
pub(crate) fn eq_ascii_ci_fast(a: &[u8], b: &[u8]) -> bool {
    eq_ascii_ci_fast_ex::<false>(a, b)
}
#[cfg(feature = "alloc")]
#[inline]
pub(crate) fn to_ascii_lower_box(bytes: &[u8]) -> alloc::boxed::Box<[u8]> {
    let mut out = alloc::vec![0u8; bytes.len()];
    _swar::copy_lower_ascii_swar(&mut out, bytes);
    out.into_boxed_slice()
}
#[inline(always)]
pub(crate) fn is_host_name_4(s: &[u8], off: usize) -> bool {
    eq_ascii_4(s, off, b"host")
}
#[inline(always)]
pub(crate) fn is_connection_name_10(s: &[u8], off: usize) -> bool {
    (((read_le_u64(s, off) | _swar::LOWER) ^ _swar::pack8(b"connecti", 0)) | u64::from((read_le_u16(s, off + 8) | 0x2020) ^ u16::from_le_bytes(*b"on"))) == 0
}
#[inline(always)]
pub(crate) const fn lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}
#[inline(always)]
pub(crate) const fn lower_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    match (lower_hex_nibble(hi), lower_hex_nibble(lo)) {
        (Some(h), Some(l)) => Some((h << 4) | l),
        _ => None,
    }
}
#[inline(always)]
pub(crate) fn skip_ows_comma(s: &[u8], i: usize) -> usize {
    skip_ows_sep(s, i, b',')
}
#[inline(always)]
pub(crate) fn scan_param_token_end_trusted(s: &[u8], mut i: usize) -> usize {
    let len = s.len();
    while i < len && !matches!(s[i], b';' | b',' | b'=' | b' ' | b'\t') {
        i += 1;
    }
    i
}
#[inline(always)]
pub(crate) fn maybe_security_header_first_rt(len: usize, first_byte: u8) -> bool {
    crate::ret_if!(len > 17, false);
    let f = first_byte | 0x20;
    (f == SEC_FIRST_BYTE_STATIC[len]) | ((len == 14) & (f == b'h'))
}
#[inline(always)]
pub(crate) fn is_tchar(s: &[u8]) -> bool {
    !s.is_empty() && tchar_name_valid(s)
}
#[inline(always)]
pub(crate) fn scan_tchar_end(s: &[u8], i: usize) -> usize {
    _swar::scan_token_end(s, i)
}
#[inline(always)]
pub(crate) fn write_i64_sink<S: ByteSink + ?Sized>(v: i64, out: &mut S) -> Result<(), SinkOverflow> {
    write_dec_sink(v.unsigned_abs(), v < 0, out)
}
#[inline(always)]
pub(crate) fn byte_mask_16(c: &[u8; 16], target: u8) -> u16 {
    let w0 = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
    let w1 = u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]);
    let m0 = ((_swar::word_has_mask(w0, target) >> 7).wrapping_mul(0x0102_0408_1020_4080) >> 56) as u16;
    let m1 = ((_swar::word_has_mask(w1, target) >> 7).wrapping_mul(0x0102_0408_1020_4080) >> 56) as u16;
    m0 | (m1 << 8)
}
#[inline(always)]
pub(crate) const fn wymix(a: u64, b: u64) -> u64 {
    let r = (a as u128).wrapping_mul(b as u128);
    (r as u64) ^ ((r >> 64) as u64)
}
#[inline]
pub(crate) fn write_quoted_escaped<S: ByteSink + ?Sized, E: From<SinkOverflow>>(val: &[u8], bad: fn(u8) -> bool, err: E, out: &mut S) -> Result<(), E> {
    write_quoted_escaped_inner(val, bad, &mut crate::sink::DynSinkRef(out)).map_err(|overflow| if overflow { SinkOverflow.into() } else { err })
}
#[inline(always)]
pub(crate) fn find_byte_from(s: &[u8], i: usize, delim: u8) -> usize {
    i + split_byte_swar(&s[i..], delim).0.len()
}
#[inline(always)]
pub(crate) fn bad_alnum(c: &[u8; 16]) -> [u8; 16] {
    map_bytes(c, |b| (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'0').saturating_sub(9)).min(b ^ b'-'))
}
#[inline(always)]
pub(crate) const fn swar_bad_vchar8(w: u64) -> u64 {
    (w | w.wrapping_sub(0x2020_2020_2020_2020) | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080
}
#[inline(always)]
fn bad_val_byte(b: u8) -> u8 {
    0x20u8.saturating_sub(b).min(b ^ 0x09) | 1u8.saturating_sub(b ^ 0x7f)
}
#[inline(always)]
pub(crate) fn bad_val(c: &[u8; 16]) -> [u8; 16] {
    map_bytes(c, bad_val_byte)
}
#[inline(always)]
pub(crate) fn bad_relaxed(c: &[u8; 16]) -> [u8; 16] {
    map_bytes(c, |b| u8::from(b == 0) | u8::from(b == b'\r') | u8::from(b == b'\n'))
}
#[inline(always)]
pub(crate) fn bad_val_fast(c: &[u8; 16]) -> [u8; 16] {
    map_bytes(c, |b| b.wrapping_sub(0x20).saturating_sub(0x5e))
}
#[inline(always)]
pub(crate) fn us16(c: &[u8; 16]) -> [u8; 16] {
    map_bytes(c, |b| if b == b'_' { 0xff } else { 0 })
}
#[inline(always)]
pub(crate) fn has_us_le16(c: &[u8; 16], nl: usize) -> bool {
    let w0 = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
    if nl <= 8 {
        nl != 0 && (_swar::word_has_mask(w0, b'_') & (u64::MAX >> (64 - (nl << 3)))) != 0
    } else {
        let w1 = u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]);
        (_swar::word_has_mask(w0, b'_') | (_swar::word_has_mask(w1, b'_') & (u64::MAX >> (64 - ((nl - 8) << 3))))) != 0
    }
}
#[inline(always)]
pub(crate) fn span_bytes(buf: &[u8], s: Span) -> Result<&[u8], SecureError> {
    s.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))
}
#[inline(always)]
pub(crate) fn parse_cl_le19(v: &[u8]) -> Option<u64> {
    v.iter().try_fold(0u64, |n, &b| {
        let d = b.wrapping_sub(b'0');
        (d <= 9).then_some(n * 10 + d as u64)
    })
}
#[cold]
#[inline(never)]
pub(crate) fn trim_slice_slow(sl: &[u8], off: usize) -> (&[u8], usize) {
    let ows = |b: &u8| !matches!(b, b' ' | b'\t');
    let s = sl.iter().position(ows).unwrap_or(sl.len());
    (&sl[s..sl[s..].iter().rposition(ows).map_or(s, |i| s + i + 1)], off + s)
}
#[inline(always)]
pub(crate) fn reject_if_forbidden_underscore(name: &[u8], strict_no_underscores: bool) -> Result<(), SecureError> {
    ensure!(!(strict_no_underscores || matches_obfuscated_header(name, OBF_FRAMING)), SecureError::UnderscoreInHeaderName);
    Ok(())
}
#[inline(always)]
pub(crate) fn is_zero_32(a: [u8; 32]) -> bool {
    a == [0u8; 32]
}
#[inline(always)]
fn or_bad_range_32<const LO: u8, const SPAN: u8>(mut acc: [u8; 32], c: &[u8; 32]) -> [u8; 32] {
    for i in 0..32 {
        acc[i] |= c[i].wrapping_sub(LO).saturating_sub(SPAN);
    }
    acc
}
#[inline(always)]
fn chunk32_pair_in_range<const LO: u8, const SPAN: u8>(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut bad = [0u8; 32];
    for i in 0..32 {
        bad[i] = a[i].wrapping_sub(LO).max(b[i].wrapping_sub(LO)).saturating_sub(SPAN);
    }
    is_zero_32(bad)
}
#[inline(always)]
pub(crate) fn is_all_vchar_sp(value: &[u8]) -> bool {
    is_all_ascii_range::<0x20, 0x5e>(value)
}
#[cold]
#[inline(never)]
fn value_control_free_slow(value: &[u8]) -> bool {
    value.iter().all(|&b| !is_ctl_byte(b))
}
#[cold]
#[inline(never)]
fn value_uri_ref_free_slow(value: &[u8]) -> bool {
    value.iter().all(|&b| b >= 0x21 && b != 0x7f)
}
#[inline(always)]
fn or_bad_relaxed_32(mut acc: [u8; 32], c: &[u8; 32]) -> [u8; 32] {
    for i in 0..32 {
        let b = c[i];
        acc[i] |= u8::from(b == 0) | u8::from(b == b'\r') | u8::from(b == b'\n');
    }
    acc
}
#[inline(always)]
const fn swar_bad_alnum8_case<const LOWER_ONLY: bool>(w: u64) -> u64 {
    let alpha = if LOWER_ONLY { w } else { w | _swar::LOWER };
    (w | (swar_out8(alpha, b'a', b'z') & swar_out8(w, b'0', b'9') & !_swar::word_has_mask(w, b'-'))) & 0x8080_8080_8080_8080
}
#[inline(always)]
const fn swar_bad_alnum4_case<const LOWER_ONLY: bool>(w: u32) -> u32 {
    let alpha = if LOWER_ONLY { w } else { w | 0x2020_2020 };
    (w | (swar_out4(alpha, b'a', b'z') & swar_out4(w, b'0', b'9') & !_swar::word_has_mask4(w, b'-'))) & 0x8080_8080
}
#[inline(always)]
fn bad_lower_alnum16(c: &[u8; 16]) -> [u8; 16] {
    map_bytes(c, |b| b.wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'0').saturating_sub(9)).min(b ^ b'-'))
}
#[cfg(feature = "crypto")]
#[cold]
#[inline(never)]
fn is_lower_tchar_name_slow(n: &[u8]) -> bool {
    n.iter().all(|&b| is_tchar_byte(b) && !b.is_ascii_uppercase())
}
#[cfg(feature = "crypto")]
#[inline(always)]
pub(crate) fn is_lower_tchar_name(n: &[u8]) -> bool {
    !n.is_empty() && (is_alnum_dash_fast::<true>(n) || is_lower_tchar_name_slow(n))
}
#[cfg(feature = "alloc")]
#[inline(always)]
pub(crate) fn tchar_name_valid_flags(n: &[u8]) -> Result<(bool, bool), SecureError> {
    crate::ret_if!(is_alnum_dash_fast::<true>(n), Ok((false, false)));
    validate_tchar_flags_slow(n)
}
#[inline(always)]
pub(crate) fn tchar_name_valid_no_us(n: &[u8]) -> Result<bool, SecureError> {
    crate::ret_if!(is_alnum_dash_fast::<false>(n), Ok(false));
    validate_tchar_slow(n)
}
#[inline]
pub(crate) fn tchar_name_valid(n: &[u8]) -> bool {
    tchar_name_valid_no_us(n).is_ok()
}
#[cfg(feature = "alloc")]
#[inline]
pub(crate) fn cmp_ascii_lower(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    for (&x, &y) in a.iter().zip(b.iter()) {
        let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
        crate::ret_if!(ord != core::cmp::Ordering::Equal, ord);
    }
    a.len().cmp(&b.len())
}
#[cold]
#[inline(never)]
fn validate_tchar_slow(n: &[u8]) -> Result<bool, SecureError> {
    let mut has_us = false;
    for &b in n {
        ensure!(is_tchar_byte(b), SecureError::MalformedHeaderName);
        has_us |= b == b'_';
    }
    Ok(has_us)
}
#[inline(always)]
pub(crate) const fn eq_ascii_lower_const(a: &[u8], lower: &[u8]) -> bool {
    crate::ret_if!(a.len() != lower.len(), false);
    let mut i = 0;
    while i < lower.len() {
        let (c, l) = (a[i], lower[i]);
        if l >= b'a' && l <= b'z' {
            crate::ret_if!((c | 0x20) != l, false);
        } else if c != l {
            return false;
        }
        i += 1;
    }
    true
}
#[inline(always)]
fn eq_ascii_ci_u64<const FORBID_DELIM: bool>(wa: u64, wb: u64) -> bool {
    crate::ret_if!(FORBID_DELIM && (_swar::word_has_mask(wa, b':') | _swar::word_has_mask(wa, b'\r') | _swar::word_has_mask(wa, b'\n')) != 0, false);
    let diff = wa ^ wb;
    crate::ret_if!(diff == 0, true);
    crate::ret_if!((diff & !0x2020_2020_2020_2020) != 0, false);
    let lc = wa | 0x2020_2020_2020_2020;
    let lo = lc & 0x7f7f_7f7f_7f7f_7f7f;
    ((diff << 2) & !((!lc) & (lo + 0x1f1f_1f1f_1f1f_1f1f) & !(lo + 0x0505_0505_0505_0505) & 0x8080_8080_8080_8080)) == 0
}
#[inline(always)]
fn eq_ascii_ci_u32<const FORBID_DELIM: bool>(wa: u32, wb: u32) -> bool {
    crate::ret_if!(FORBID_DELIM && (_swar::word_has_mask4(wa, b':') | _swar::word_has_mask4(wa, b'\r') | _swar::word_has_mask4(wa, b'\n')) != 0, false);
    let diff = wa ^ wb;
    crate::ret_if!(diff == 0, true);
    crate::ret_if!((diff & !0x2020_2020) != 0, false);
    let lc = wa | 0x2020_2020;
    let lo = lc & 0x7f7f_7f7f;
    ((diff << 2) & !((!lc) & (lo + 0x1f1f_1f1f) & !(lo + 0x0505_0505) & 0x8080_8080)) == 0
}
#[inline(always)]
fn eq_ascii_ci_16<const FORBID_DELIM: bool>(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut bad = [0u8; 16];
    for i in 0..16 {
        let (ca, cb) = (a[i], b[i]);
        let (diff, lc) = (ca ^ cb, ca | 0x20);
        let not_alpha = lc.wrapping_sub(b'a').saturating_sub(25);
        let mut lane = (diff & !0x20) | if (diff & 0x20) != 0 { not_alpha } else { 0 };
        if FORBID_DELIM {
            lane |= u8::from(ca == b':' || ca == b'\r' || ca == b'\n');
        }
        bad[i] = lane;
    }
    !is_nonzero16(bad)
}
#[inline]
pub(crate) fn eq_ascii_ci_fast_ex<const FORBID_DELIM: bool>(a: &[u8], b: &[u8]) -> bool {
    let len = a.len();
    crate::ret_if!(len != b.len(), false);
    if len >= 16 {
        let mut i = 0usize;
        while i + 16 <= len {
            crate::ret_if!(!eq_ascii_ci_16::<FORBID_DELIM>(chunk16(a, i), chunk16(b, i)), false);
            i += 16;
        }
        return i == len || eq_ascii_ci_16::<FORBID_DELIM>(chunk16(a, len - 16), chunk16(b, len - 16));
    }
    crate::ret_if!(len >= 8, eq_ascii_ci_u64::<FORBID_DELIM>(read_le_u64(a, 0), read_le_u64(b, 0)) && eq_ascii_ci_u64::<FORBID_DELIM>(read_le_u64(a, len - 8), read_le_u64(b, len - 8)));
    crate::ret_if!(len >= 4, eq_ascii_ci_u32::<FORBID_DELIM>(read_le_u32(a, 0), read_le_u32(b, 0)) && eq_ascii_ci_u32::<FORBID_DELIM>(read_le_u32(a, len - 4), read_le_u32(b, len - 4)));
    let mut i = 0usize;
    while i < len {
        let ca = a[i];
        crate::ret_if!((FORBID_DELIM && matches!(ca, b':' | b'\r' | b'\n')) || !ca.eq_ignore_ascii_case(&b[i]), false);
        i += 1;
    }
    true
}
#[doc = "The RFC 9110 tchar table, used for header-name validation."]
pub const TE_TOKEN_CHARS: [bool; 256] = {
    let (mut t, mut i) = ([false; 256], 0usize);
    while i < 256 {
        (t[i], i) = (matches!(i as u8, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'), i + 1);
    }
    t
};
#[doc = "Static reference to the RFC 9110 tchar table (64-byte aligned), avoiding duplicated `.rodata` for runtime indexing."]
pub static TE_TOKEN_CHARS_STATIC: Aligned64<[bool; 256]> = Aligned64(TE_TOKEN_CHARS);
#[doc = "Shared RFC 9110 tchar lookup table alias for sibling crates."]
#[doc(hidden)]
pub use TE_TOKEN_CHARS as TOKEN_MAP;
#[doc = "Shared static ASCII hexadecimal nibble lookup table (64-byte aligned; `0..=15`, or `0xFF` for non-hex bytes)."]
#[doc(hidden)]
pub static HEX_LUT: Aligned64<[u8; 256]> = Aligned64({
    let (mut t, mut i) = ([0xFFu8; 256], 0usize);
    while i < 256 {
        (t[i], i) = (
            match i as u8 {
                b'0'..=b'9' => i as u8 - b'0',
                b'a'..=b'f' => i as u8 - b'a' + 10,
                b'A'..=b'F' => i as u8 - b'A' + 10,
                _ => 0xFF,
            },
            i + 1,
        );
    }
    t
});
#[doc = "Static reference to the shared ASCII hexadecimal nibble lookup table (`0..=15`, or `0xFF` for non-hex bytes)."]
pub use HEX_LUT as HEX_LUT_STATIC;
crate::pub_getters! {
    #[inline(always)] fn is_tchar_byte(b: u8) -> bool =>
        (CHAR_FLAGS[b as usize] & CF_AUTH_TCHAR) != 0, "Returns `true` if `b` is a valid RFC 9110 token character (`tchar`), backed by the shared static flag table.";
    #[inline(always)] fn hex_nibble(b: u8) -> u8 => HEX_LUT_STATIC[b as usize], "Returns the ASCII hexadecimal nibble value (`0..=15`) for `b`, or `0xFF` if `b` is not a hex digit.";
    #[inline(always)] fn host_valid(value: &[u8]) -> bool => (!value.is_empty() && !value[value.len() - 1].is_ascii_digit() && host_alpha_fast(value)) || uri::host_valid_impl(value),
        "Validates a `Host` value (`host[:port]` or `[IPv6][:port]`) per RFC 3986 §3.2.3.";
    #[inline] fn te_chunked(value: &[u8], allow_list: bool) -> bool => if !allow_list { eq_ascii_ci_fast(trim_ows(value), b"chunked") } else { te_list_line(value) == Some(true) },
        "True when `value` is `chunked`, or (with `allow_list`) a tchar token list ending in a single `chunked`.";
    "True when `value` contains no control bytes except TAB and no `0x7F`." => fn value_control_free(value: &[u8]) -> bool = is_all_vchar_sp(value) || value_control_free_slow(value);
}
pub(crate) const CF_PCHAR_MASK: u16 = 0x0003;
pub(crate) const CF_AUTH_TCHAR: u16 = 1 << 2;
pub(crate) const CF_URI_UNRES: u16 = 1 << 3;
pub(crate) const CF_AUTH_OWS: u16 = CF_CC_OWS;
pub(crate) const CF_AUTH_OWS_COMMA: u16 = 1 << 4;
pub(crate) const CF_AUTH_T68: u16 = 1 << 5;
pub(crate) const CF_COOKIE: u16 = 1 << 6;
pub(crate) const CF_TRACESTATE_KEY_TAIL: u16 = 1 << 7;
pub(crate) const CF_SFV_KEY: u16 = 1 << 9;
pub(crate) const CF_SFV_TOKEN: u16 = 1 << 10;
pub(crate) const CF_SFV_B64: u16 = 1 << 11;
pub(crate) const CF_CC_NOT_LOWER_TCHAR: u16 = 1 << 12;
pub(crate) const CF_CC_UNDERSCORE: u16 = 1 << 13;
pub(crate) const CF_CC_OWS: u16 = 1 << 14;
pub(crate) const CF_CC_NOT_PCHAR: u16 = 1 << 15;
pub(crate) const CHAR_FLAGS_CONST: [u16; 256] = {
    let (mut t, mut i) = ([0u16; 256], 0usize);
    while i < 256 {
        let b = i as u8;
        let pchar: u16 = match b {
            b'%' => 3,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?' => 1,
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' | b'[' | b']' => 2,
            _ => 0,
        };
        let (ows, tchar) = (matches!(b, b' ' | b'\t'), TE_TOKEN_CHARS[i]);
        let mut f = pchar;
        f |= if tchar { CF_AUTH_TCHAR } else { 0 };
        f |= if !tchar || b.is_ascii_uppercase() { CF_CC_NOT_LOWER_TCHAR } else { 0 };
        f |= if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            CF_URI_UNRES | CF_AUTH_T68
        } else if matches!(b, b'+' | b'/') {
            CF_AUTH_T68
        } else {
            0
        };
        f |= if ows {
            CF_AUTH_OWS_COMMA | CF_CC_OWS
        } else if b == b',' {
            CF_AUTH_OWS_COMMA
        } else {
            0
        };
        f |= if matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E) { CF_COOKIE } else { 0 };
        f |= if b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'*' | b'/') { CF_TRACESTATE_KEY_TAIL } else { 0 };
        f |= if b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*') { CF_SFV_KEY } else { 0 };
        f |= if tchar || matches!(b, b':' | b'/') { CF_SFV_TOKEN } else { 0 };
        f |= if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/') { CF_SFV_B64 } else { 0 };
        f |= if b == b'_' { CF_CC_UNDERSCORE } else { 0 };
        f |= if pchar != 1 { CF_CC_NOT_PCHAR } else { 0 };
        (t[i], i) = (f, i + 1);
    }
    t
};
#[derive(Clone, Copy, Debug)]
pub(crate) struct Utf8ByteStepper {
    need: u8,
    lo: u8,
    hi: u8,
}
impl Utf8ByteStepper {
    #[inline(always)]
    pub const fn new() -> Self {
        Self { need: 0, lo: 0x80, hi: 0xBF }
    }
    #[inline]
    pub fn push(&mut self, b: u8) -> bool {
        if self.need == 0 {
            let Some((n, lo, hi)) = (match b {
                0x00..=0x7F => return true,
                0xC2..=0xDF => Some((1, 0x80, 0xBF)),
                0xE0 => Some((2, 0xA0, 0xBF)),
                0xE1..=0xEC | 0xEE..=0xEF => Some((2, 0x80, 0xBF)),
                0xED => Some((2, 0x80, 0x9F)),
                0xF0 => Some((3, 0x90, 0xBF)),
                0xF1..=0xF3 => Some((3, 0x80, 0xBF)),
                0xF4 => Some((3, 0x80, 0x8F)),
                _ => None,
            }) else {
                return false;
            };
            (self.need, self.lo, self.hi) = (n, lo, hi);
            true
        } else {
            crate::ret_if!(b < self.lo || b > self.hi, false);
            (self.need, self.lo, self.hi) = (self.need - 1, 0x80, 0xBF);
            true
        }
    }
    #[inline(always)]
    pub const fn is_complete(self) -> bool {
        self.need == 0
    }
}
/// 64-byte cache-line-aligned wrapper for static lookup tables.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(64))]
pub struct Aligned64<T>(pub T);
impl<T> core::ops::Deref for Aligned64<T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &T {
        &self.0
    }
}
impl<T, const N: usize, I: core::slice::SliceIndex<[T]>> core::ops::Index<I> for Aligned64<[T; N]> {
    type Output = I::Output;
    #[inline(always)]
    fn index(&self, index: I) -> &Self::Output {
        &self.0[index]
    }
}
impl<T, const N: usize> AsRef<[T]> for Aligned64<[T; N]> {
    #[inline(always)]
    fn as_ref(&self) -> &[T] {
        &self.0
    }
}
impl<T: PartialEq, const N: usize> PartialEq<[T; N]> for Aligned64<[T; N]> {
    #[inline(always)]
    fn eq(&self, other: &[T; N]) -> bool {
        self.0 == *other
    }
}
impl<T: PartialEq, const N: usize> PartialEq<&[T; N]> for Aligned64<[T; N]> {
    #[inline(always)]
    fn eq(&self, other: &&[T; N]) -> bool {
        self.0 == **other
    }
}
pub(crate) static SEC_FIRST_BYTE_STATIC: Aligned64<[u8; 18]> = Aligned64([0, 0, 0, 0, b'h', 0, b'e', b'u', 0, 0, b'c', 0, 0, 0, b'c', 0, 0, b't']);
#[doc(hidden)]
#[inline]
pub fn walk_quoted_chunks<'a, const UNESCAPE: bool, E: Copy>(raw: &'a [u8], bad: impl Fn(u8) -> bool, ctl_err: E, syn_err: E, mut on_slice: impl FnMut(&'a [u8]) -> Result<(), E>) -> Result<(), E> {
    let mut i = 0usize;
    while i < raw.len() {
        let next = scan_clean_quoted(raw, i);
        if next > i {
            on_slice(&raw[i..next])?;
        }
        brk_if!(next == raw.len());
        let b = raw[next];
        if b == b'\\' {
            let &c = raw.get(next + 1).ok_or(syn_err)?;
            bail_if!(bad(c), ctl_err);
            on_slice(&raw[next + usize::from(UNESCAPE)..next + 2])?;
            i = next + 2;
        } else if b == b'"' {
            return Err(syn_err);
        } else {
            bail_if!(bad(b), ctl_err);
            on_slice(&raw[next..next + 1])?;
            i = next + 1;
        }
    }
    Ok(())
}
#[doc(hidden)]
#[inline]
pub fn unescape_quoted_to_sink<S: ByteSink + ?Sized, E: Copy + From<SinkOverflow>>(raw: &[u8], bad: impl Fn(u8) -> bool, ctl_err: E, syn_err: E, out: &mut S) -> Result<usize, E> {
    if out.is_unbounded() {
        out.reserve(raw.len());
    }
    sink::write_atomic(out, |s| walk_quoted_chunks::<true, _>(raw, bad, ctl_err, syn_err, |seg| Ok(s.try_extend_from_slice(seg)?)))
}
pub(crate) const DEC_PAIRS: &[u8; 200] =
    b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
pub(crate) use _swar::DEC_PAIRS_STATIC;
#[inline]
pub(crate) fn fmt_u64_back(mut u: u64, buf: &mut [u8]) -> usize {
    let mut i = buf.len();
    while u >= 100 {
        let rem = (u % 100) as usize * 2;
        u /= 100;
        i -= 2;
        (buf[i], buf[i + 1]) = (DEC_PAIRS_STATIC[rem], DEC_PAIRS_STATIC[rem + 1]);
    }
    if u >= 10 {
        let rem = (u as usize) * 2;
        i -= 2;
        (buf[i], buf[i + 1]) = (DEC_PAIRS_STATIC[rem], DEC_PAIRS_STATIC[rem + 1]);
    } else {
        i -= 1;
        buf[i] = b'0' + u as u8;
    }
    i
}
#[inline(always)]
fn write_dec_sink<S: ByteSink + ?Sized>(u: u64, neg: bool, out: &mut S) -> Result<(), SinkOverflow> {
    let mut buf = [0u8; 21];
    let mut i = fmt_u64_back(u, &mut buf);
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    out.try_extend_from_slice(&buf[i..])
}
#[inline(always)]
pub(crate) fn scan_all_16(s: &[u8], f: impl Fn(&[u8; 16]) -> [u8; 16]) -> bool {
    let ((chunks, rem), mut acc) = (s.as_chunks::<16>(), [0u8; 16]);
    for c in chunks {
        acc = or16(acc, f(c));
    }
    if !rem.is_empty() {
        acc = or16(acc, f(chunk16(s, s.len() - 16)));
    }
    !is_nonzero16(acc)
}
#[inline(always)]
pub(crate) fn scan_all_16_8_1(s: &[u8], bad16: fn(&[u8; 16]) -> [u8; 16], bad8: fn(u64) -> u64, ok1: fn(u8) -> bool) -> bool {
    let l = s.len();
    if l >= 16 {
        scan_all_16(s, bad16)
    } else if l >= 8 {
        (bad8(read_le_u64(s, 0)) | bad8(read_le_u64(s, l - 8))) == 0
    } else {
        s.iter().all(|&b| ok1(b))
    }
}
#[inline]
pub(crate) fn scan_clean_vchar_sp_3<const D1: u8, const D2: u8, const D3: u8>(s: &[u8], mut i: usize) -> usize {
    while i + 16 <= s.len() {
        let (c, mut m) = (chunk16(s, i), 0u16);
        for (k, &b) in c.iter().enumerate() {
            m |= u16::from(b.wrapping_sub(0x20) > 0x5e || b == D1 || b == D2 || b == D3) << k;
        }
        crate::ret_if!(m != 0, i + m.trailing_zeros() as usize);
        i += 16;
    }
    if i + 8 <= s.len() {
        let w = read_le_u64(s, i);
        let m = swar_bad_vchar8(w) | _swar::word_has_mask(w, D1) | _swar::word_has_mask(w, D2) | _swar::word_has_mask(w, D3);
        crate::ret_if!(m != 0, i + (m.trailing_zeros() >> 3) as usize);
        i += 8;
    }
    while i < s.len() {
        let b = s[i];
        brk_if!(b.wrapping_sub(0x20) > 0x5e || b == D1 || b == D2 || b == D3);
        i += 1;
    }
    i
}
#[inline(always)]
pub(crate) fn scan_clean_quoted(s: &[u8], i: usize) -> usize {
    scan_clean_vchar_sp_3::<b'"', b'\\', b'\\'>(s, i)
}
#[inline]
pub(crate) fn parse_u64_decimal<E: Copy>(b: &[u8], bad_digit: E, overflow: E) -> Result<u64, E> {
    ensure!(!b.is_empty(), bad_digit);
    crate::ret_if!(b.len() <= 19, parse_cl_le19(b).ok_or(bad_digit));
    let mut v = 0u64;
    for &c in b {
        let d = c.wrapping_sub(b'0');
        ensure!(d <= 9, bad_digit);
        v = v.checked_mul(10).and_then(|x| x.checked_add(d as u64)).ok_or(overflow)?;
    }
    Ok(v)
}
#[inline]
pub(crate) fn write_raw_quoted<S: ByteSink + ?Sized, E: Copy + From<SinkOverflow>>(val: &[u8], bad: impl Fn(u8) -> bool, ctl_err: E, syn_err: E, out: &mut S) -> Result<(), E> {
    out.try_push(b'"')?;
    walk_quoted_chunks::<false, _>(val, bad, ctl_err, syn_err, |seg| Ok(out.try_extend_from_slice(seg)?))?;
    Ok(out.try_push(b'"')?)
}
#[inline]
fn write_quoted_escaped_inner(val: &[u8], bad: fn(u8) -> bool, out: &mut dyn ByteSink) -> Result<(), bool> {
    out.try_push(b'"').map_err(|_| true)?;
    let mut i = 0usize;
    while i < val.len() {
        let next = scan_clean_quoted(val, i);
        if next > i {
            out.try_extend_from_slice(&val[i..next]).map_err(|_| true)?;
        }
        brk_if!(next == val.len());
        let b = val[next];
        crate::bail_if!(bad(b), false);
        if b == b'"' || b == b'\\' {
            out.try_extend_from_slice(&[b'\\', b]).map_err(|_| true)?;
        } else {
            out.try_push(b).map_err(|_| true)?;
        }
        i = next + 1;
    }
    out.try_push(b'"').map_err(|_| true)
}
#[derive(Clone, Debug)]
pub(crate) struct StreamCursor<'a> {
    pub rest: &'a [u8],
    pub started: bool,
    pub done: bool,
}
impl<'a> StreamCursor<'a> {
    #[inline(always)]
    pub const fn new(rest: &'a [u8]) -> Self {
        Self { rest, started: false, done: false }
    }
    #[inline]
    pub fn step<T, E>(&mut self, empty_err: Option<E>, f: impl FnOnce(&'a [u8]) -> Result<(T, Option<&'a [u8]>), E>) -> Option<Result<T, E>> {
        if self.done {
            return None;
        } else if !self.started {
            self.started = true;
            self.rest = trim_ows(self.rest);
            if self.rest.is_empty() {
                self.done = true;
                return empty_err.map(Err);
            }
        }
        match f(self.rest) {
            Ok((v, nx)) => {
                match nx {
                    Some(r) => self.rest = r,
                    None => self.done = true,
                }
                Some(Ok(v))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}
#[inline(always)]
pub(crate) fn classify_name_kind(n: &[u8]) -> NameKind {
    use NameKind::*;
    match n.len() {
        4 if is_host_name_4(n, 0) => Host,
        6 if eq_ascii_4(n, 0, b"expe") && (read_le_u16(n, 4) | 0x2020) == u16::from_le_bytes(*b"ct") => Expect,
        7 if eq_ascii_4(n, 0, b"upgr") && eq_ascii_4(n, 3, b"rade") => Upgrade,
        10 if is_connection_name_10(n, 0) => Connection,
        14 if _swar::is_content_length_14(n) => ContentLength,
        14 if n[4] == b'2' && n[5] == b'-' && eq_ascii_4(n, 0, b"http") && eq_ascii_8(n, 6, b"settings") => Http2Settings,
        17 if _swar::is_transfer_encoding_17(n) => TransferEncoding,
        _ => Other,
    }
}
#[inline(always)]
pub(crate) fn has_underscore_fast(n: &[u8]) -> bool {
    let l = n.len();
    if l >= 16 {
        !scan_all_16(n, us16)
    } else if l >= 8 {
        (_swar::word_has_mask(read_le_u64(n, 0), b'_') | _swar::word_has_mask(read_le_u64(n, l - 8), b'_')) != 0
    } else if l >= 4 {
        let (w0, w1) = (read_le_u32(n, 0) as u64, read_le_u32(n, l - 4) as u64);
        _swar::word_has_mask(w0 | (w1 << 32), b'_') != 0
    } else {
        n.contains(&b'_')
    }
}
#[inline(always)]
pub(crate) fn name_has_no_us_fast(b: &[u8], no: usize, nl: usize) -> bool {
    crate::ret_if!(nl == 0 || nl > 32, false);
    if nl <= 8 {
        no + 8 <= b.len() && _swar::word_has_mask(read_le_u64(b, no) & (u64::MAX >> (64 - 8 * nl)), b'_') == 0
    } else if nl <= 16 {
        (_swar::word_has_mask(read_le_u64(b, no), b'_') | _swar::word_has_mask(read_le_u64(b, no + nl - 8), b'_')) == 0
    } else {
        (_swar::word_has_mask(read_le_u64(b, no), b'_')
            | _swar::word_has_mask(read_le_u64(b, no + 8), b'_')
            | _swar::word_has_mask(read_le_u64(b, no + nl - 16), b'_')
            | _swar::word_has_mask(read_le_u64(b, no + nl - 8), b'_'))
            == 0
    }
}
#[inline(always)]
pub(crate) fn classify_name_trusted(b: &[u8], no: usize, nl: usize) -> (bool, NameKind) {
    crate::ret_if!(name_has_no_us_fast(b, no, nl), (false, if maybe_security_header_first_rt(nl, b[no]) { classify_name_kind(&b[no..no + nl]) } else { NameKind::Other }));
    let n = &b[no..no + nl];
    let us = n.contains(&b'_');
    (us, if us || nl > 17 { NameKind::Other } else { classify_name_kind(n) })
}
#[inline(always)]
pub(crate) fn classify_name_untrusted(b: &[u8], no: usize, nl: usize) -> Result<(bool, NameKind), SecureError> {
    let n = &b[no..no + nl];
    let us = if nl <= 16 && no + 16 <= b.len() {
        masked_nonzero16(bad_alnum(chunk16(b, no)), nl) && validate_tchar_slow(n)?
    } else if (17..=32).contains(&nl) {
        is_nonzero16(or16(bad_alnum(chunk16(n, 0)), bad_alnum(chunk16(n, nl - 16)))) && validate_tchar_slow(n)?
    } else if nl > 32 {
        !scan_all_16(n, bad_alnum) && validate_tchar_slow(n)?
    } else {
        validate_tchar_slow(n)?
    };
    Ok((us, if us || !maybe_security_header_first_rt(nl, b[no]) { NameKind::Other } else { classify_name_kind(n) }))
}
#[doc = "Parses an RFC 9110 §8.6 `Content-Length` value (`1*DIGIT`, checked arithmetic)."]
#[inline]
pub fn parse_content_length(value: &[u8]) -> Option<u64> {
    match value.len() {
        0 => None,
        1..=19 => parse_cl_le19(value),
        _ => value.iter().try_fold(0u64, |n, &b| {
            let d = b.wrapping_sub(b'0');
            (d <= 9).then(|| n.checked_mul(10)?.checked_add(d as u64)).flatten()
        }),
    }
}
crate::pub_getters! {
    #[inline(always)] #[doc(hidden)] "Trims leading and trailing HTTP OWS (`SP` / `HTAB`) from `value`." => fn trim_ows(value: &[u8]) -> &[u8]  = trim_slice(value, 0).0;
}
#[inline(always)]
pub(crate) fn trim_slice(mut sl: &[u8], mut off: usize) -> (&[u8], usize) {
    if let Some((&b' ', r)) = sl.split_first() {
        (sl, off) = (r, off + 1);
    }
    crate::ret_if!(sl.is_empty(), (sl, off));
    let (a, b) = (sl[0], sl[sl.len() - 1]);
    crate::ret_if!((a <= b' ' && (a == b' ' || a == b'\t')) || (b <= b' ' && (b == b' ' || b == b'\t')), trim_slice_slow(sl, off));
    (sl, off)
}
#[inline(always)]
pub(crate) fn host_alpha_fast(v: &[u8]) -> bool {
    let l = v.len();
    crate::ret_if!(!(8..=31).contains(&l) || v[0] == b'.' || v[l - 1] == b'.', false);
    if l <= 16 {
        let (w0, w1, bad) = (read_le_u64(v, 0), read_le_u64(v, l - 8), |w: u64| (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'-', b'.'))) & 0x8080_8080_8080_8080);
        crate::ret_if!((bad(w0) | bad(w1)) != 0, false);
        let (d0, d1) = (_swar::word_has_mask(w0, b'.'), _swar::word_has_mask(w1, b'.'));
        return ((d0 & (d0 >> 8)) | (d1 & (d1 >> 8))) == 0 && !(l == 16 && v[7] == b'.' && v[8] == b'.');
    }
    let (c0, c0s, c1, c1s, mut bad) = (chunk16(v, 0), chunk16(v, 1), chunk16(v, l - 16), chunk16(v, l - 17), [0u8; 16]);
    for i in 0..16 {
        let (a, b) = (c0[i], c1[i]);
        bad[i] = (a | 0x20).wrapping_sub(b'a').saturating_sub(25).min(a.wrapping_sub(b'-').saturating_sub(1))
            | (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'-').saturating_sub(1))
            | u8::from((a == b'.') & (c0s[i] == b'.'))
            | u8::from((b == b'.') & (c1s[i] == b'.'));
    }
    !is_nonzero16(bad)
}
#[inline(always)]
const fn swar_bad_ascii_range8<const LO: u8, const SPAN: u8>(w: u64) -> u64 {
    let (lo8, hi8) = ((LO as u64) * 0x0101_0101_0101_0101, (0x7fu8.wrapping_sub(LO.wrapping_add(SPAN)) as u64) * 0x0101_0101_0101_0101);
    (w | w.wrapping_sub(lo8) | w.wrapping_add(hi8)) & 0x8080_8080_8080_8080
}
#[inline(never)]
fn is_all_ascii_range_gt64<const LO: u8, const SPAN: u8>(value: &[u8]) -> bool {
    let (mut a0, mut a1, (chunks, rem)) = ([0u8; 32], [0u8; 32], value.as_chunks::<64>());
    for ch in chunks {
        if let (Some(c0), Some(c1)) = (ch.first_chunk::<32>(), ch.last_chunk::<32>()) {
            (a0, a1) = (or_bad_range_32::<LO, SPAN>(a0, c0), or_bad_range_32::<LO, SPAN>(a1, c1));
        }
    }
    if !rem.is_empty() {
        if let Some(r0) = rem.first_chunk::<32>() {
            a0 = or_bad_range_32::<LO, SPAN>(a0, r0);
        }
        if let Some(tail) = value.last_chunk::<32>() {
            a1 = or_bad_range_32::<LO, SPAN>(a1, tail);
        }
    }
    let mut bad = [0u8; 32];
    for i in 0..32 {
        bad[i] = a0[i] | a1[i];
    }
    is_zero_32(bad)
}
#[inline(always)]
pub(crate) fn is_all_ascii_range<const LO: u8, const SPAN: u8>(value: &[u8]) -> bool {
    let l = value.len();
    if l > 64 {
        is_all_ascii_range_gt64::<LO, SPAN>(value)
    } else if let (Some(f), Some(t)) = (value.first_chunk::<32>(), value.last_chunk::<32>()) {
        chunk32_pair_in_range::<LO, SPAN>(f, t)
    } else if l >= 16 {
        let (a, b, mut bad) = (chunk16(value, 0), chunk16(value, l - 16), [0u8; 16]);
        for i in 0..16 {
            bad[i] = a[i].wrapping_sub(LO).max(b[i].wrapping_sub(LO)).saturating_sub(SPAN);
        }
        !is_nonzero16(bad)
    } else if l >= 8 {
        (swar_bad_ascii_range8::<LO, SPAN>(read_le_u64(value, 0)) | swar_bad_ascii_range8::<LO, SPAN>(read_le_u64(value, l - 8))) == 0
    } else if l >= 4 {
        let (lo4, hi4) = ((LO as u32) * 0x0101_0101, (0x7fu8.wrapping_sub(LO.wrapping_add(SPAN)) as u32) * 0x0101_0101);
        let (w0, w1) = (read_le_u32(value, 0), read_le_u32(value, l - 4));
        (((w0 | w0.wrapping_sub(lo4) | w0.wrapping_add(hi4)) | (w1 | w1.wrapping_sub(lo4) | w1.wrapping_add(hi4))) & 0x8080_8080) == 0
    } else {
        value.iter().fold(0u8, |a, &b| a | b.wrapping_sub(LO).saturating_sub(SPAN)) == 0
    }
}
/// True when `value` contains no control bytes, SP, HTAB, or `0x7F` (single fused SIMD/SWAR pass).
#[inline]
pub(crate) fn value_uri_ref_free(value: &[u8]) -> bool {
    is_all_ascii_range::<0x21, 0x5d>(value) || value_uri_ref_free_slow(value)
}
#[inline(never)]
fn value_relaxed_free_ge32(value: &[u8]) -> bool {
    let (mut a0, mut a1, (chunks, rem)) = ([0u8; 32], [0u8; 32], value.as_chunks::<64>());
    for ch in chunks {
        if let (Some(c0), Some(c1)) = (ch.first_chunk::<32>(), ch.last_chunk::<32>()) {
            (a0, a1) = (or_bad_relaxed_32(a0, c0), or_bad_relaxed_32(a1, c1));
        }
    }
    if !rem.is_empty() {
        if let Some(r0) = rem.first_chunk::<32>() {
            a0 = or_bad_relaxed_32(a0, r0);
        }
        if let Some(tail) = value.last_chunk::<32>() {
            a1 = or_bad_relaxed_32(a1, tail);
        }
    }
    let mut bad = [0u8; 32];
    for i in 0..32 {
        bad[i] = a0[i] | a1[i];
    }
    is_zero_32(bad)
}
/// True when `value` contains no NUL (`0x00`), CR (`\r`), or LF (`\n`) bytes (SIMD/SWAR).
#[inline(always)]
pub(crate) fn value_relaxed_free(value: &[u8]) -> bool {
    let l = value.len();
    if l >= 32 {
        value_relaxed_free_ge32(value)
    } else if l >= 16 {
        !is_nonzero16(or16(bad_relaxed(chunk16(value, 0)), bad_relaxed(chunk16(value, l - 16))))
    } else if l >= 8 {
        let (w0, w1) = (read_le_u64(value, 0), read_le_u64(value, l - 8));
        (_swar::word_has_mask(w0, 0) | _swar::word_has_mask(w0, b'\r') | _swar::word_has_mask(w0, b'\n') | _swar::word_has_mask(w1, 0) | _swar::word_has_mask(w1, b'\r') | _swar::word_has_mask(w1, b'\n')) == 0
    } else if l >= 4 {
        let (w0, w1) = (read_le_u32(value, 0), read_le_u32(value, l - 4));
        (_swar::word_has_mask4(w0, 0) | _swar::word_has_mask4(w0, b'\r') | _swar::word_has_mask4(w0, b'\n') | _swar::word_has_mask4(w1, 0) | _swar::word_has_mask4(w1, b'\r') | _swar::word_has_mask4(w1, b'\n')) == 0
    } else {
        value.iter().all(|&b| b != 0 && b != b'\r' && b != b'\n')
    }
}
#[inline(always)]
pub(crate) fn is_alnum_dash_fast<const LOWER_ONLY: bool>(n: &[u8]) -> bool {
    let l = n.len();
    if l >= 16 {
        scan_all_16(n, if LOWER_ONLY { bad_lower_alnum16 } else { bad_alnum })
    } else if l >= 8 {
        (swar_bad_alnum8_case::<LOWER_ONLY>(read_le_u64(n, 0)) | swar_bad_alnum8_case::<LOWER_ONLY>(read_le_u64(n, l - 8))) == 0
    } else if l >= 4 {
        (swar_bad_alnum4_case::<LOWER_ONLY>(read_le_u32(n, 0)) | swar_bad_alnum4_case::<LOWER_ONLY>(read_le_u32(n, l - 4))) == 0
    } else if l > 0 {
        let w = match l {
            1 => (n[0] as u32) | 0x6161_6100,
            2 => (read_le_u16(n, 0) as u32) | 0x6161_0000,
            _ => (read_le_u16(n, 0) as u32) | ((n[2] as u32) << 16) | 0x6100_0000,
        };
        swar_bad_alnum4_case::<LOWER_ONLY>(w) == 0
    } else {
        false
    }
}
#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn validate_tchar_flags_slow(n: &[u8]) -> Result<(bool, bool), SecureError> {
    let (mut has_us, mut has_up) = (false, false);
    for &b in n {
        ensure!(is_tchar_byte(b), SecureError::MalformedHeaderName);
        has_us |= b == b'_';
        has_up |= b.is_ascii_uppercase();
    }
    Ok((has_us, has_up))
}
macro_rules! def_err_enum {
    ($(#[$meta:meta])* $v:vis enum $n:ident { $($k:ident => $m:literal),* $(,)? }) => {
        $(#[$meta])*
        #[non_exhaustive]
        #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
        $v enum $n {
            $(#[doc = $m] $k,)*
        }
        impl core::fmt::Display for $n {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                static MSGS: &[&str] = &[$($m,)*];
                f.write_str(MSGS[*self as usize])
            }
        }
        impl core::error::Error for $n {}
    };
}
pub(crate) use def_err_enum;
macro_rules! impl_typed_header {
    ($ty:ty, $err:ty, $kh:ident, |$v:ident| $dec:expr, |$s:ident, $o:ident| $enc:expr) => {
        impl<'a> crate::TypedHeader<'a> for $ty {
            type DecodeError = $err;
            type EncodeError = crate::SinkOverflow;
            const NAME: crate::TypedHeaderName = crate::TypedHeaderName::Known(crate::KnownHeader::$kh);
            #[inline]
            fn decode($v: &'a [u8]) -> core::result::Result<Self, Self::DecodeError> {
                $dec
            }
            #[inline]
            fn encode<S: crate::ByteSink + ?Sized>(&$s, $o: &mut S) -> core::result::Result<usize, Self::EncodeError> {
                $enc
            }
        }
    };
    ($ty:ty, $err:ty, $kh:ident, copy) => {
        crate::impl_typed_header!($ty, $err, $kh, |v| Self::parse(v), |self, out| Self::encode(*self, out));
    };
    ($ty:ty, $err:ty, $kh:ident) => {
        crate::impl_typed_header!($ty, $err, $kh, |v| Self::parse(v), |self, out| Self::encode(self, out));
    };
}
pub(crate) use impl_typed_header;
/// Internal shared token-list parsing, validation, and formatting helpers.
#[doc(hidden)]
pub mod _token_list {
    use crate::{_swar, read_le_u64, trim_ows, write_atomic, ByteSink, SinkOverflow, SliceSink};
    use core::{fmt, result};
    /// Zero-allocation iterator over comma-separated RFC 9110 tokens.
    #[derive(Clone, Debug)]
    pub struct TokenListIter<'a> {
        rest: &'a [u8],
    }
    impl<'a> TokenListIter<'a> {
        pub_getters! {
            #[inline(always)] const fn new(raw: &'a [u8]) -> Self => Self { rest: raw }, "Creates a new token-list iterator over `raw`.";
        }
    }
    impl<'a> Iterator for TokenListIter<'a> {
        type Item = &'a [u8];
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            let (b, s) = (self.rest, _swar::skip_ows_sep(self.rest, 0, b','));
            if s >= b.len() {
                self.rest = b"";
                return None;
            }
            let e = _swar::scan_token_end(b, s);
            if e == s {
                self.rest = b"";
                return None;
            }
            self.rest = &b[e..];
            Some(&b[s..e])
        }
    }
    impl core::iter::FusedIterator for TokenListIter<'_> {}
    /// Validates a comma-separated RFC 9110 token list, returning `(trimmed, count, saw_star)`.
    #[inline]
    pub fn validate_token_list<E: Copy>(input: &[u8], err: E) -> result::Result<(&[u8], usize, bool), E> {
        let (b, mut i, mut count, mut saw_star) = (trim_ows(input), 0usize, 0usize, false);
        while i < b.len() {
            i = _swar::skip_ows_sep(b, i, b',');
            brk_if!(i >= b.len());
            let s = i;
            i = _swar::scan_token_end(b, i);
            ensure!(i > s, err);
            count += 1;
            if i - s == 1 && b[s] == b'*' {
                saw_star = true;
            }
            i = _swar::skip_ows(b, i);
            if i < b.len() {
                ensure!(b[i] == b',', err);
                i += 1;
            }
        }
        Ok((b, count, saw_star))
    }
    /// Returns `true` when `raw` is already canonically delimited by `<SEP> ` with no extraneous OWS.
    #[inline]
    pub fn is_canonical_delimited<const SEP: u8, const REJECT_QUOTE: bool>(raw: &[u8]) -> bool {
        let sep_ok = |i: usize| i > 0 && i + 2 < raw.len() && raw[i + 1] == b' ' && !matches!(raw[i + 2], b' ' | b'\t') && raw[i + 2] != SEP && (!REJECT_QUOTE || raw[i + 2] != b'"');
        let (len, mut i) = (raw.len(), 0usize);
        while i + 8 <= len {
            let w = read_le_u64(raw, i);
            let mut m = _swar::word_has_mask(w, SEP) | _swar::word_has_mask(w, b' ') | _swar::word_has_mask(w, b'\t');
            if REJECT_QUOTE {
                m |= _swar::word_has_mask(w, b'"');
            }
            if m == 0 {
                i += 8;
                continue;
            }
            i += (m.trailing_zeros() >> 3) as usize;
            crate::ret_if!(raw[i] != SEP || !sep_ok(i), false);
            i += 2;
        }
        while i < len {
            let b = raw[i];
            if b == SEP {
                crate::ret_if!(!sep_ok(i), false);
                i += 2;
            } else if matches!(b, b' ' | b'\t') || (REJECT_QUOTE && b == b'"') {
                return false;
            } else {
                i += 1;
            }
        }
        true
    }
    crate::pub_getters! {
        "Formats a validated raw token list into `dst`." => fn format_raw_token_list(raw: &[u8], dst: &mut [u8]) -> Option<usize> = encode_raw_token_list(raw, &mut SliceSink::new(dst)).ok();
        "Encodes a slice of items as a comma-separated token list into `out`." =>
            fn encode_mapped_tokens[T, S: ByteSink + ?Sized](items: &[T], as_bytes: fn(&T) -> &[u8], out: &mut S) -> result::Result<usize, SinkOverflow> = encode_comma_list(items.iter().map(as_bytes), out);
    }
    #[inline]
    fn encode_comma_list<'a, I: Iterator<Item = &'a [u8]>, S: ByteSink + ?Sized>(items: I, out: &mut S) -> result::Result<usize, SinkOverflow> {
        write_atomic(out, |o| {
            let mut first = true;
            for tok in items {
                if !first {
                    o.try_extend_from_slice(b", ")?;
                }
                first = false;
                o.try_extend_from_slice(tok)?;
            }
            Ok(())
        })
    }
    /// Encodes a validated raw token list into `out`.
    #[inline]
    pub fn encode_raw_token_list<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S) -> result::Result<usize, SinkOverflow> {
        if is_canonical_delimited::<b',', false>(raw) {
            out.try_extend_from_slice(raw)?;
            return Ok(raw.len());
        }
        encode_comma_list(TokenListIter::new(raw), out)
    }
    /// Displays a validated raw token list into `f`.
    #[inline]
    pub fn display_raw_token_list(raw: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::ret_if!(is_canonical_delimited::<b',', false>(raw), f.write_str(core::str::from_utf8(raw).map_err(|_| fmt::Error)?));
        display_token_list(TokenListIter::new(raw), f)
    }
    /// Displays a [`TokenListIter`] into `f`.
    #[inline]
    pub fn display_token_list(iter: TokenListIter<'_>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, tok) in iter.enumerate() {
            if idx > 0 {
                f.write_str(", ")?;
            }
            f.write_str(core::str::from_utf8(tok).map_err(|_| fmt::Error)?)?;
        }
        Ok(())
    }
}
pub(crate) use _token_list::{display_raw_token_list, encode_mapped_tokens, encode_raw_token_list, format_raw_token_list, is_canonical_delimited, validate_token_list, TokenListIter};
macro_rules! def_token_list_iter {
    ($doc:literal, $name:ident) => {
        #[doc = $doc]
        #[derive(Clone, Debug)]
        pub struct $name<'a>(crate::TokenListIter<'a>);
        impl<'a> Iterator for $name<'a> {
            type Item = &'a [u8];
            #[inline]
            fn next(&mut self) -> Option<Self::Item> {
                self.0.next()
            }
        }
        impl core::iter::FusedIterator for $name<'_> {}
    };
}
pub(crate) use def_token_list_iter;
macro_rules! impl_token_list_header {
    ($ty:ident, $iter:ident, $err:ty, $kh:ident, $parse_fn:ident, $parse_doc:literal, $iter_doc:literal, $enc_doc:literal, $fmt_doc:literal) => {
        impl<'a> $ty<'a> {
            #[doc = $parse_doc]
            #[inline]
            pub fn parse(input: &'a [u8]) -> core::result::Result<Self, $err> {
                $parse_fn(input)
            }
            #[doc = $iter_doc]
            #[inline(always)]
            pub const fn iter(&self) -> $iter<'a> {
                $iter(crate::TokenListIter::new(self.raw))
            }
            #[doc = $enc_doc]
            #[inline]
            pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> core::result::Result<usize, crate::SinkOverflow> {
                crate::encode_raw_token_list(self.raw, out)
            }
            #[doc = $fmt_doc]
            #[inline]
            pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> {
                crate::format_raw_token_list(self.raw, dst)
            }
        }
        crate::impl_typed_header!($ty<'a>, $err, $kh);
        impl core::fmt::Display for $ty<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                crate::display_raw_token_list(self.raw, f)
            }
        }
    };
}
pub(crate) use impl_token_list_header;
