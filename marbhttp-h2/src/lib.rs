//! HTTP/2 (RFC 9113) & HPACK (RFC 7541) codec with zero external runtime dependencies, `no_std`-capable and integrated with `marbhttp-header-secure`.
//!
//! ```
//! use marbhttp_h2::{encode_frame, Frame, H2Config, H2Connection, H2Event, HpackEncoder, CLIENT_PREFACE};
//! let (mut enc, mut block, mut wire) = (HpackEncoder::default(), Vec::new(), CLIENT_PREFACE.to_vec());
//! enc.encode_into(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-length", b"5")], &mut block);
//! encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &block, pad_len: 0 }, &mut wire).unwrap();
//! encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: 0 }, &mut wire).unwrap();
//! let mut conn = H2Connection::new(H2Config::new());
//! let pos = conn.feed_preface(&wire).unwrap();
//! let (H2Event::RequestHeaders { stream_id, head, end_stream }, n) = conn.feed_frame(&wire[pos..]).unwrap() else { unreachable!() };
//! assert_eq!((stream_id, end_stream, head.content_length, head.method(conn.header_scratch())), (1, false, Some(5), b"POST".as_slice()));
//! let (H2Event::Data { data, end_stream, .. }, _) = conn.feed_frame(&wire[pos + n..]).unwrap() else { unreachable!() };
//! assert_eq!((data, end_stream), (b"hello".as_slice(), true));
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;
#[macro_use]
extern crate marbhttp_header_secure;

pub(crate) use marbhttp_header_secure::binary_http::get_or_alloc_boxed;

macro_rules! def_methods {
    () => {};
    ($doc:literal => $vis:vis fn $name:ident $(<$($g:tt),*>)? ($($a:tt)*) $(-> $ret:ty)? => { $($b:tt)* } $($r:tt)*) => {
        #[doc = $doc] #[inline] $vis fn $name $(<$($g),*>)? ($($a)*) $(-> $ret)? { $($b)* }
        def_methods!($($r)*);
    };
    ($doc:literal => $vis:vis const fn $name:ident $(<$($g:tt),*>)? ($($a:tt)*) $(-> $ret:ty)? => { $($b:tt)* } $($r:tt)*) => {
        #[doc = $doc] #[inline] $vis const fn $name $(<$($g),*>)? ($($a)*) $(-> $ret)? { $($b)* }
        def_methods!($($r)*);
    };
    ($vis:vis fn $name:ident $(<$($g:tt),*>)? ($($a:tt)*) $(-> $ret:ty)? => { $($b:tt)* } $($r:tt)*) => {
        #[inline] $vis fn $name $(<$($g),*>)? ($($a)*) $(-> $ret)? { $($b)* }
        def_methods!($($r)*);
    };
    ($vis:vis const fn $name:ident $(<$($g:tt),*>)? ($($a:tt)*) $(-> $ret:ty)? => { $($b:tt)* } $($r:tt)*) => {
        #[inline] $vis const fn $name $(<$($g),*>)? ($($a)*) $(-> $ret)? { $($b)* }
        def_methods!($($r)*);
    };
    (@raw $(#[$m:meta])* $($doc:literal =>)? $vis:vis fn $name:ident $(<$($g:tt),*>)? ($($a:tt)*) $(-> $ret:ty)? => { $($b:tt)* } $($r:tt)*) => {
        $(#[$m])* $(#[doc = $doc])? $vis fn $name $(<$($g),*>)? ($($a)*) $(-> $ret)? { $($b)* }
        def_methods!($($r)*);
    };
    (@raw $(#[$m:meta])* $($doc:literal =>)? $vis:vis const fn $name:ident $(<$($g:tt),*>)? ($($a:tt)*) $(-> $ret:ty)? => { $($b:tt)* } $($r:tt)*) => {
        $(#[$m])* $(#[doc = $doc])? $vis const fn $name $(<$($g),*>)? ($($a)*) $(-> $ret)? { $($b)* }
        def_methods!($($r)*);
    };
}

macro_rules! wire_enum {
    ($(#[$ed:meta])* pub enum $name:ident ($repr:ty, $from:ident, $as:ident, $udoc:literal) { $($var:ident = $val:literal $(=> $disp:literal)?, $doc:literal;)* }) => {
        $(#[$ed])* #[repr($repr)] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum $name { $(#[doc = $doc] $var = $val,)* #[doc = $udoc] Unknown($repr) = <$repr>::MAX }
        impl $name {
            /// Converts a raw wire identifier into this enum.
            #[inline(always)] pub const fn $from(v: $repr) -> Self { match v { $($val => Self::$var,)* other => Self::Unknown(other) } }
            /// Returns the raw wire identifier.
            #[inline(always)] pub const fn $as(self) -> $repr {
                if let Self::Unknown(v) = self {
                    return v;
                }
                match self {
                    $(Self::$var => $val,)*
                    Self::Unknown(v) => v,
                }
            }
        }
        wire_enum!(@disp $name { $($var $(=> $disp)?,)* });
    };
    (@disp $name:ident { $($var:ident => $disp:literal,)+ }) => { impl core::fmt::Display for $name { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { match *self { $(Self::$var => f.write_str($disp),)+ Self::Unknown(c) => write!(f, "UNKNOWN({c:#x})") } } } };
    (@disp $name:ident { $($var:ident,)* }) => {};
}

/// RFC 9113 HTTP/2 error codes, error scoping, and unified `H2Error` type.
///
/// ```
/// use marbhttp_h2::error::{ErrorCode, ErrorScope, H2Error};
/// assert_eq!(H2Error::StreamClosed.error_code(), ErrorCode::StreamClosed);
/// assert_eq!(H2Error::StreamClosed.scope(), ErrorScope::Stream);
/// assert!(H2Error::ProtocolError.is_connection_error());
/// assert!(H2Error::Incomplete.is_local_error());
/// ```
pub mod error {
    use core::fmt;
    use marbhttp_header_secure::{SecureError, SinkOverflow};

    doc_enum! {
        /// RFC 9113 §5.4 error scope for an [`H2Error`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ErrorScope { Connection => "Connection-level error (RFC 9113 §5.4.1): send `GOAWAY` and close."; Stream => "Stream-level error (RFC 9113 §5.4.2): send `RST_STREAM` for the affected stream."; Local => "Local/transient operational error (e.g. `Incomplete` or `BufferTooSmall`)."; }
    }
    doc_struct! {
        /// Context preserved when a stream-level error occurs in [`crate::H2Connection`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct StreamErrorContext { stream_id: u32 => "Affected stream ID."; error_code: ErrorCode => "Wire error code for `RST_STREAM`."; error: H2Error => "Triggering [`H2Error`]."; }
    }

    wire_enum! {
        /// HTTP/2 error codes defined in RFC 9113 §7.
        pub enum ErrorCode(u32, from_u32, as_u32, "Unrecognized 32-bit extension error code.") {
            NoError = 0x0 => "NO_ERROR", "`0x0`: Graceful shutdown."; ProtocolError = 0x1 => "PROTOCOL_ERROR", "`0x1`: Protocol error.";
            InternalError = 0x2 => "INTERNAL_ERROR", "`0x2`: Implementation fault."; FlowControlError = 0x3 => "FLOW_CONTROL_ERROR", "`0x3`: Flow-control limits exceeded.";
            SettingsTimeout = 0x4 => "SETTINGS_TIMEOUT", "`0x4`: Settings not acknowledged."; StreamClosed = 0x5 => "STREAM_CLOSED", "`0x5`: Frame received for closed stream.";
            FrameSizeError = 0x6 => "FRAME_SIZE_ERROR", "`0x6`: Frame size incorrect."; RefusedStream = 0x7 => "REFUSED_STREAM", "`0x7`: Stream not processed.";
            Cancel = 0x8 => "CANCEL", "`0x8`: Stream cancelled."; CompressionError = 0x9 => "COMPRESSION_ERROR", "`0x9`: Compression state not updated.";
            ConnectError = 0xa => "CONNECT_ERROR", "`0xa`: TCP connection error for CONNECT."; EnhanceYourCalm = 0xb => "ENHANCE_YOUR_CALM", "`0xb`: Processing capacity exceeded.";
            InadequateSecurity = 0xc => "INADEQUATE_SECURITY", "`0xc`: Negotiated TLS parameters unacceptable."; Http11Required = 0xd => "HTTP_1_1_REQUIRED", "`0xd`: Use HTTP/1.1.";
        }
    }

    macro_rules! define_h2_errors {
        ($($variant:ident => $code:ident, $scope:ident, $msg:literal, $doc:literal;)*) => {
            /// Errors produced by HTTP/2 framing, HPACK, validation, and connection state machines.
            #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum H2Error { $(#[doc = $doc] $variant,)* /// Error returned by `marbhttp-header-secure`.
                HeaderSecurity(SecureError), }
            impl H2Error {
                /// Maps this error to its RFC 9113 §7 [`ErrorCode`].
                #[inline] pub const fn error_code(&self) -> ErrorCode { match *self { $(Self::$variant => ErrorCode::$code,)* Self::HeaderSecurity(_) => ErrorCode::ProtocolError } }
                /// Alias for [`Self::error_code`] matching `marbhttp-h3::H3Error::h3_error_code`.
                #[inline] pub const fn h2_error_code(&self) -> ErrorCode { self.error_code() }
                /// Returns whether this error is stream-scoped, connection-scoped, or local.
                #[inline] pub const fn scope(&self) -> ErrorScope { match *self { $(Self::$variant => ErrorScope::$scope,)* Self::HeaderSecurity(_) => ErrorScope::Stream } }
                /// Returns `true` if this error requires closing the connection (`GOAWAY`).
                #[inline] pub const fn is_connection_error(&self) -> bool { matches!(self.scope(), ErrorScope::Connection) }
                /// Returns `true` if this error is stream-scoped (`RST_STREAM`).
                #[inline] pub const fn is_stream_error(&self) -> bool { matches!(self.scope(), ErrorScope::Stream) }
                /// Returns `true` if this error is a local/transient operational error.
                #[inline] pub const fn is_local_error(&self) -> bool { matches!(self.scope(), ErrorScope::Local) }
            }
            impl fmt::Display for H2Error { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { match *self { $(Self::$variant => f.write_str($msg),)* Self::HeaderSecurity(e) => write!(f, "HTTP/2 header security error: {e}") } } }
            impl From<SecureError> for H2Error { #[inline] fn from(err: SecureError) -> Self { Self::HeaderSecurity(err) } }
            impl From<SinkOverflow> for H2Error { #[inline] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall } }
            impl core::error::Error for H2Error { fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { match self { Self::HeaderSecurity(e) => Some(e), _ => None } } }
        };
    }

    define_h2_errors! {
        Incomplete => ProtocolError, Local, "incomplete HTTP/2 input", "Input buffer does not yet contain a complete preface or frame."; InvalidPreface => ProtocolError, Connection, "invalid HTTP/2 client connection preface", "Client connection preface does not match RFC 9113 §3.4."; FrameSizeError => FrameSizeError, Connection, "HTTP/2 frame size error", "Frame payload length violates `max_frame_size` or fixed frame size rules.";
        StreamFrameSizeError => FrameSizeError, Stream, "HTTP/2 stream frame size error", "Stream-scoped frame size violation (e.g. `PRIORITY` length != 5)."; ProtocolError => ProtocolError, Connection, "HTTP/2 protocol error", "General RFC 9113 protocol violation."; StreamProtocolError => ProtocolError, Stream, "HTTP/2 stream protocol error", "Stream-scoped RFC 9113 protocol violation.";
        InvalidPadding => ProtocolError, Connection, "HTTP/2 invalid frame padding", "Padding length equals or exceeds remaining frame payload length."; InvalidStreamId => ProtocolError, Connection, "HTTP/2 invalid stream identifier", "Stream ID is invalid for the frame type or violates monotonicity."; StreamClosed => StreamClosed, Stream, "HTTP/2 stream is closed", "Frame received for a half-closed remote or peer-reset stream.";
        ConnectionStreamClosed => StreamClosed, Connection, "HTTP/2 closed stream violation", "Frame received for an implicitly closed or closed stream requiring teardown."; RefusedStream => RefusedStream, Stream, "HTTP/2 stream refused", "Stream refused because concurrency limit or GOAWAY was reached."; FlowControlError => FlowControlError, Connection, "HTTP/2 flow-control error", "Connection flow-control window exhausted or violated.";
        StreamFlowControlError => FlowControlError, Stream, "HTTP/2 stream flow-control error", "Stream flow-control window exhausted or overflowed."; WindowOverflow => FlowControlError, Connection, "HTTP/2 flow-control window overflow", "Connection flow-control window increment would overflow `2^31 - 1` or was zero."; ContinuationRequired => ProtocolError, Connection, "HTTP/2 CONTINUATION frame required", "Expected a `CONTINUATION` frame for the active header block.";
        UnexpectedContinuation => ProtocolError, Connection, "HTTP/2 unexpected CONTINUATION frame", "Received an unexpected `CONTINUATION` frame without an open header block."; ContinuationLimitExceeded => EnhanceYourCalm, Connection, "HTTP/2 CONTINUATION frame limit exceeded", "Exceeded configured `max_continuation_frames` flood limit."; RapidResetLimitExceeded => EnhanceYourCalm, Connection, "HTTP/2 RST_STREAM rate limit exceeded", "Exceeded configured `max_rst_stream_per_conn` Rapid Reset limit.";
        ControlFrameLimitExceeded => EnhanceYourCalm, Connection, "HTTP/2 control frame flood limit exceeded", "Exceeded configured `max_control_frames` flood limit."; OutboundControlFrameLimitExceeded => EnhanceYourCalm, Connection, "HTTP/2 outbound control frame queue limit exceeded", "Exceeded configured `max_outbound_control_frames` queue limit."; MaxConcurrentStreamsExceeded => RefusedStream, Stream, "HTTP/2 maximum concurrent streams exceeded", "Exceeded configured `max_concurrent_streams` limit."; HeaderListTooLarge => ProtocolError, Connection, "HTTP/2 header list exceeds configured limit", "Decoded header list size exceeded configured `max_header_list_size`.";
        CompressionError => CompressionError, Connection, "HPACK compression error", "HPACK decoding or compression state error."; InvalidHuffman => CompressionError, Connection, "HPACK invalid Huffman encoding", "Invalid HPACK Huffman code or EOS padding."; IntegerOverflow => CompressionError, Connection, "HPACK integer overflow", "HPACK integer representation overflowed.";
        InvalidTableIndex => CompressionError, Connection, "HPACK invalid table index", "HPACK static/dynamic table index is zero or out of bounds."; InvalidDynamicTableSizeUpdate => CompressionError, Connection, "HPACK invalid dynamic table size update", "HPACK dynamic table size update appeared mid-block or exceeded protocol max."; InvalidPseudoHeader => ProtocolError, Stream, "HTTP/2 invalid pseudo-header", "Missing, duplicate, unknown, or misordered HTTP/2 pseudo-header.";
        ForbiddenHeader => ProtocolError, Stream, "HTTP/2 forbidden connection-specific header", "Forbidden HTTP/1.x connection-specific header or invalid `te` header."; InvalidHeaderName => ProtocolError, Stream, "HTTP/2 invalid header name", "Invalid HTTP/2 header name."; InvalidHeaderValue => ProtocolError, Stream, "HTTP/2 invalid header value", "Invalid HTTP/2 header value.";
        ContentLengthMismatch => ProtocolError, Stream, "HTTP/2 DATA length does not match content-length", "Received `DATA` length does not match `content-length`."; BodyTooLarge => ProtocolError, Stream, "HTTP/2 message body exceeds configured maximum size", "Request or response body or `content-length` exceeded configured maximum size."; BufferTooSmall => InternalError, Local, "destination buffer too small", "Destination buffer is too small for encoding.";
        H2cUpgradeDisabled => ProtocolError, Connection, "h2c HTTP/1.1 upgrade is disabled", "`h2c` HTTP/1.1 upgrade is disabled by [`crate::H2Config::allow_h2c_upgrade`]."; InvalidH2cUpgrade => ProtocolError, Connection, "invalid h2c HTTP/1.1 upgrade request", "Invalid HTTP/1.1 `Upgrade: h2c` request or `HTTP2-Settings` header."; SettingsTimeout => SettingsTimeout, Connection, "HTTP/2 SETTINGS ACK timeout", "Peer failed to acknowledge local `SETTINGS` within configured timeout.";
        KeepAliveTimeout => NoError, Connection, "HTTP/2 keep-alive PING ACK timeout", "Peer failed to acknowledge keep-alive `PING` within configured timeout.";
        PingStrikeLimitExceeded => EnhanceYourCalm, Connection, "HTTP/2 peer PING strike limit exceeded", "Peer exceeded configured server `PING` strike limit.";
        DataFrameBudgetExceeded => EnhanceYourCalm, Connection, "HTTP/2 small DATA frame overhead budget exceeded", "Peer exceeded configured connection-level small `DATA` frame overhead budget.";
        ConnectionAgeGraceExpired => NoError, Connection, "HTTP/2 max connection age grace period expired", "Active streams did not drain before `max_connection_age_grace_us` expired.";
        CapsuleError => ProtocolError, Stream, "HTTP/2 capsule protocol error", "Malformed or unexpected RFC 9297 HTTP Capsule on an Extended CONNECT stream.";
    }
}

pub mod conn;
pub mod frame;
pub mod h2c;
pub mod hpack;
mod lifecycle;
mod outbound;
mod sched;
pub mod webtransport;
/// RFC 7541 Appendix B static Huffman codec backed by [`marbhttp_header_secure::huffman`].
///
/// ```
/// use marbhttp_h2::huffman::{huffman_decode, huffman_encode};
/// let (mut enc, mut dec) = (Vec::new(), Vec::new());
/// huffman_encode(b"www.example.com", &mut enc);
/// huffman_decode(&enc, &mut dec, 64).unwrap();
/// assert_eq!(dec, b"www.example.com");
/// ```
pub mod huffman {
    use crate::error::H2Error;
    pub use marbhttp_header_secure::huffman::{huffman_encode, huffman_encode_into, huffman_encoded_len};
    use marbhttp_header_secure::{binary_http::as_dyn_sink, huffman as shared, ByteSink};
    def_methods! { @raw #[inline(never)] fn huffman_decode_dyn(input: &[u8], out: &mut dyn ByteSink, max_out_len: usize) -> Result<(), H2Error> => { shared::huffman_decode_into(input, out, max_out_len).map(|_| ()).map_err(|e| match e { shared::HuffmanError::OutputTooLarge => H2Error::HeaderListTooLarge, _ => H2Error::InvalidHuffman, }) } }
    #[doc = "Decodes RFC 7541 Appendix B Huffman-encoded bytes from `input` into any [`ByteSink`], enforcing `max_out_len`."]
    #[inline(always)]
    pub fn huffman_decode<S: ByteSink + ?Sized>(input: &[u8], out: &mut S, max_out_len: usize) -> Result<(), H2Error> {
        huffman_decode_dyn(input, &mut as_dyn_sink(out), max_out_len)
    }
}
/// RFC 9113 §8.2/§8.3 and RFC 8441 HTTP/2 header validation integrated with `marbhttp-header-secure`.
///
/// ```
/// use marbhttp_h2::hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder};
/// use marbhttp_h2::validate::{validate_h2_request, validate_h2_trailers_allowlist};
/// use marbhttp_h2::SecureConfig;
/// let (mut enc, mut dec, mut sc, mut block) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
/// enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], &mut block);
/// dec.decode_into(&block, &mut sc, 4096).unwrap();
/// let head = validate_h2_request(&sc, &SecureConfig::new()).unwrap();
/// assert_eq!(head.method(&sc), b"GET");
/// sc.clear();
/// sc.push_raw(b"x-checksum", b"ok").unwrap();
/// validate_h2_trailers_allowlist(&sc, &SecureConfig::new(), &[b"X-Checksum"]).unwrap();
/// ```
pub mod validate {
    pub use marbhttp_header_secure::binary_http::{Framing, RequestMethod};
    mod inner {
        marbhttp_header_secure::define_binary_http_validate!(
            "HTTP/2",
            H2RequestHead,
            H2ResponseHead,
            crate::hpack::HeaderBlockScratch,
            crate::error::H2Error,
            true,
            true,
            validate_h2_request_inner,
            validate_h2_response,
            validate_h2_trailers,
            crate::hpack::HeaderBlockScratch::validation_provenance
        );
        def_methods! { @raw #[cold] #[inline(never)] pub(crate) fn validate_req_cold(sc: &crate::hpack::HeaderBlockScratch, cfg: &marbhttp_header_secure::SecureConfig) -> Result<H2RequestHead, crate::error::H2Error> => { validate_h2_request_inner(sc, cfg) } }
    }
    pub(crate) use inner::{map_err, validate_req_cold};
    pub use inner::{validate_h2_response, validate_h2_trailers, H2RequestHead, H2ResponseHead};
    #[doc = "Validates a decoded HTTP/2 request header block against RFC and `marbhttp-header-secure` security policies."]
    #[inline(always)]
    pub fn validate_h2_request(sc: &crate::hpack::HeaderBlockScratch, cfg: &marbhttp_header_secure::SecureConfig) -> Result<H2RequestHead, crate::error::H2Error> {
        if let Some(head) = sc.try_fast_request(cfg) {
            return Ok(head.into());
        }
        inner::validate_req_cold(sc, cfg)
    }
    #[doc = "Validates a decoded HTTP/2 trailing header block and enforces an explicit RFC 9110 §6.5.1 `Trailer` field-name allowlist."]
    pub fn validate_h2_trailers_allowlist(sc: &crate::hpack::HeaderBlockScratch, cfg: &marbhttp_header_secure::SecureConfig, allowed_names: &[&[u8]]) -> Result<(), crate::error::H2Error> {
        validate_h2_trailers(sc, cfg)?;
        marbhttp_header_secure::binary_http::validate_trailers_allowlist(sc.headers(), sc.buffer(), allowed_names).map_err(map_err)
    }
    #[doc = "Validates a decoded HTTP/2 trailing header block against a precompiled O(1) [`marbhttp_header_secure::TrailerAllowlist`] without per-call hash table rebuilds or heap allocations."]
    pub fn validate_h2_trailers_with_allowlist(
        sc: &crate::hpack::HeaderBlockScratch, cfg: &marbhttp_header_secure::SecureConfig, allowlist: &marbhttp_header_secure::TrailerAllowlist<'_>,
    ) -> Result<(), crate::error::H2Error> {
        validate_h2_trailers(sc, cfg)?;
        marbhttp_header_secure::binary_http::validate_trailers_allowlist_compiled(sc.headers(), sc.buffer(), allowlist).map_err(map_err)
    }
    #[doc = "Evaluates a validated HTTP/2 request against an RFC 8470 [`marbhttp_header_secure::early_data::EarlyDataPolicy`], inspecting `Early-Data: 1` and credential headers (`authorization`, `proxy-authorization`, `cookie`)."]
    pub fn evaluate_h2_early_data(
        head: &H2RequestHead, sc: &crate::hpack::HeaderBlockScratch, received_in_early_data: bool, policy: &marbhttp_header_secure::early_data::EarlyDataPolicy,
    ) -> marbhttp_header_secure::early_data::EarlyDataDecision {
        let (mut has_hdr, mut has_creds) = (false, false);
        for (name, value) in sc.iter() {
            if name == marbhttp_header_secure::early_data::EARLY_DATA_HEADER_NAME && marbhttp_header_secure::early_data::EarlyData::parse(value).is_ok() {
                has_hdr = true;
            } else if matches!(name, b"authorization" | b"proxy-authorization" | b"cookie") {
                has_creds = true;
            }
        }
        let req = marbhttp_header_secure::early_data::EarlyDataRequest::new(head.method(sc), head.path(sc).unwrap_or(b""))
            .with_received_in_early_data(received_in_early_data)
            .with_has_early_data_header(has_hdr)
            .with_has_credentials(has_creds);
        policy.evaluate(&req)
    }
}
pub use conn::{ActiveStreams, BatchFeedError, FeedError, FeedOutcome, H2Config, H2Connection, H2ConnectionStats, H2Event, H2PaddingPolicy, H2Role, PriorityScheduler, RemoteExtensionSettings, StreamState};
pub use error::{ErrorCode, ErrorScope, H2Error, StreamErrorContext};
pub use frame::{
    decode_capsule, decode_frames_batch, encode_capsule, encode_data_segments, encode_frame, encode_frames_batch, encode_headers_segments, encode_settings, parse_frame, verify_preface, write_client_preface, Capsule,
    CapsuleReader, Frame, FrameFlags, FrameHeader, FrameSegments, FrameType, OriginIter, PrioritySpec, Setting, SettingId, SettingsIter, StreamPriority, CAPSULE_TYPE_DATAGRAM, CLIENT_PREFACE,
    DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE,
};
pub use h2c::{
    decode_base64url_no_pad, decode_base64url_no_pad_into, decode_http2_settings, decode_http2_settings_into, detect_cleartext_protocol, encode_base64url_no_pad, encode_base64url_no_pad_into,
    encode_config_http2_settings, encode_http2_settings, validate_h2c_upgrade_response, CleartextProtocol, H2C_UPGRADE_RESPONSE,
};
pub use hpack::{decode_int, encode_int, encode_int_into, DynamicTable, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE, HPACK_ENTRY_OVERHEAD, STATIC_TABLE};
pub use huffman::{huffman_decode, huffman_encode, huffman_encode_into, huffman_encoded_len};
pub use marbhttp_header_secure::early_data::{
    can_retry_after_425, has_early_data_header, is_idempotent_method, is_safe_method, EarlyData, EarlyDataDecision, EarlyDataError, EarlyDataPolicy, EarlyDataRequest, TooEarlyReason, EARLY_DATA_HEADER_NAME,
    TOO_EARLY_H2_H3_HEADERS, TOO_EARLY_STATUS,
};
pub use marbhttp_header_secure::{
    is_forbidden_trailer_name, BoundedVecSink, ByteSink, ExtensiblePriority, Header, HeaderMap, RequestHead, ResponseHead, SecureConfig, SecureError, SinkOverflow, SliceSink, Span, TrailerAllowlist,
    TrailerAllowlistError, MAX_CUSTOM_ALLOWLIST,
};
pub use validate::{
    evaluate_h2_early_data, validate_h2_request, validate_h2_response, validate_h2_trailers, validate_h2_trailers_allowlist, validate_h2_trailers_with_allowlist, Framing, H2RequestHead, H2ResponseHead, RequestMethod,
};
pub use webtransport::{
    check_same_origin, decode_wt_capsule, decode_wt_capsule_wire, decode_wt_protocol, encode_wt_available_protocols, encode_wt_capsule, encode_wt_protocol, negotiate_wt_protocol, parse_webtransport_request,
    parse_wt_available_protocols, webtransport_request_headers, webtransport_request_headers_with_protocols, webtransport_response_headers, webtransport_response_headers_with_protocol, OriginPolicy, WebTransportConfig,
    WebTransportRequest, WebTransportSession, WebTransportSessionState, WebTransportStreamDir, WtCapsule,
};

def_methods! { @raw #[inline(never)] pub(crate) fn copy_lower_ascii_outlined(dst: &mut [u8], src: &[u8]) => { for (d, &b) in dst.iter_mut().zip(src) { *d = b.to_ascii_lowercase(); } } }

macro_rules! pub_aliases { ($($doc:literal => $a:ident $(<$lt:lifetime>)? = $t:ty;)*) => { $(#[doc = $doc] pub type $a $(<$lt>)? = $t;)* }; }
pub_aliases! {
    "Alias for [`ErrorCode`] matching `marbhttp-h3::H3ErrorCode`." => H2ErrorCode = ErrorCode; "Alias for [`ErrorScope`] matching `marbhttp-h3::H3ErrorScope`." => H2ErrorScope = ErrorScope;
    "Alias for [`Framing`] for cross-crate disambiguation with `marbhttp-body::Framing`." => H2Framing = Framing;
    "Alias for [`Frame`] matching `marbhttp-h3::H3Frame`." => H2Frame<'a> = Frame<'a>; "Alias for [`FrameHeader`] matching `marbhttp-h3::H3FrameHeader`." => H2FrameHeader = FrameHeader;
    "Alias for [`FrameType`] matching `marbhttp-h3::H3FrameType`." => H2FrameType = FrameType; "Alias for [`StreamPriority`] matching `marbhttp-h3::H3Priority`." => H2Priority = StreamPriority;
    "Alias for [`PriorityScheduler`] matching `marbhttp-h3::H3PriorityScheduler`." => H2PriorityScheduler = PriorityScheduler;
    "Alias for [`Setting`] matching `marbhttp-h3::H3Setting`." => H2Setting = Setting; "Alias for [`SettingId`] matching `marbhttp-h3::H3SettingId`." => H2SettingId = SettingId;
    "Alias for [`SettingsIter`] matching `marbhttp-h3::H3SettingsIter`." => H2SettingsIter<'a> = SettingsIter<'a>; "Alias for [`OriginIter`] matching `marbhttp-h3::H3OriginIter`." => H2OriginIter<'a> = OriginIter<'a>;
    "Alias for [`Capsule`] matching `marbhttp-h3::H3Capsule`." => H2Capsule<'a> = Capsule<'a>; "Alias for [`CapsuleReader`] matching `marbhttp-h3::H3CapsuleReader`." => H2CapsuleReader = CapsuleReader;
}
