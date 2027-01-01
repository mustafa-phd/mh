# marbhttp-header-secure

Standalone secure HEAD validation and zero-copy HTTP header codecs for
`marbhttp-header`. Zero runtime dependencies, MSRV 1.89, `#![forbid(unsafe_code)]`,
and `no_std` compatible (Cargo features: `default = ["std"]`, `alloc`, `std`).

## Quickstart

```rust
use marbhttp_header_secure::{validate_request_headers_strict, Header, SecureConfig, Span};

let raw = b"POST /v1/orders HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 12\r\n\r\n";
let headers = [
    Header { name: Span { off: 26, len: 4 }, value: Span { off: 32, len: 15 } },
    Header { name: Span { off: 49, len: 14 }, value: Span { off: 65, len: 2 } },
];
let cfg = SecureConfig::new();
let meta = validate_request_headers_strict(
    raw,
    &headers,
    &cfg,
    Some(Span { off: 5, len: 10 }),
    1,
    Some(Span { off: 0, len: 4 }),
).unwrap();
assert_eq!(meta.content_length, Some(12));
assert!(!meta.is_chunked);
assert!(meta.should_keep_alive_request(1));
```

## What it is

The secure implementation lives ONLY here. `marbhttp-header` depends on
this crate and re-exports its API (`SecureConfig`, `SecureOutcome`,
`SecureResponseOutcome`, `SecureMetadata`, `ConnectionSignals`,
`SecureError`, `SecureStatus`, `SecureResponseStatus`, `ParseError`) for
callers of `marbhttp_header::span::parse_request_secure` and
`parse_response_secure`. (Cargo forbids
mutual dependencies, so the reverse direction — this crate
depending on `marbhttp-header` — is impossible; this crate is
dependency-free and span-based, and `marbhttp-header` adapts
its spans to it.)

## API

- `validate_request_headers_strict(buf, headers, config, path, version, method)`:
  fail-closed request validation over header spans (always runs OWS trim,
  value-control, tchar name, strict CRLF, and all framing checks).
- `validate_preparsed_request_headers(buf, headers, config, path, version, method)`:
  request validation over spans already syntax-validated by
  `marbhttp-header`'s parser in the same call (skips redundant syntax
  re-checks; framing checks are never skipped).
- `validate_response_headers(buf, headers, config, version, status)` and
  `validate_preparsed_response_headers(buf, headers, config, version, status)`:
  fail-closed and preparsed response header validators.
- `ConnectionSignals` (embedded in `SecureMetadata`, `SecureOutcome`, and
  `SecureResponseOutcome`): compact 1-byte bitfield of observed `Connection`
  tokens (`has_keep_alive`, `has_close`, `has_upgrade`), backing
  `should_keep_alive` / `should_keep_alive_request` /
  `should_keep_alive_response` / `should_keep_alive_without_body` and
  `is_protocol_upgrade`.
- `SecureConfig` (`#[non_exhaustive]`, `SecureConfig::new()` /
  `Default::default()` plus `const fn with_*` fluent builders) defaults:
  `max_head` 65536, `max_headers` 48, `max_name` 256, `max_value` 65536,
  `strict_no_underscores` true, `allow_te_list` false, `strict_crlf` true,
  `max_leading_empty_lines` 0, `allow_leading_empty_crlf` false,
  `allow_missing_reason_sp` false, `max_content_length` 2^63 - 1,
  `allow_any_method` false, `max_target` 65536, `allow_browser_target` false,
  plus opt-in response leniency flags aligned with `SpanConfig`
  (`allow_spaces_after_header_name_in_responses`,
  `allow_multiple_spaces_in_response_status_delimiters`,
  `allow_relaxed_header_values`, all `false` by default).
  `marbhttp_header::span::parse_request_secure_default` scales `max_headers`
  to the request's capacity N; an explicit config's `max_headers` is clamped
  by N. `SecureError` and `ParseError` are `#[non_exhaustive]`.
- **`auth`**: Zero-copy, allocation-free RFC 9110 §11 HTTP authentication
  credential and challenge parsers and `ByteSink` encoders
  (`parse_authorization`, `decode_basic_into`, `encode_basic`,
  `encode_bearer`, `encode_challenge`, `encode_challenge_token68`,
  `Credentials`, `AuthScheme`, `AuthPayload`, `BasicCredentials`,
  `Challenge`, `ChallengeIter`, `AuthParam`, `AuthParamIter`, `AuthError`).
- **`cors`**: Zero-copy, allocation-free RFC 6454 / Fetch `Origin` and
  `Access-Control-*` CORS header parsers, policy evaluator (`CorsPolicy`,
  `CorsDecision::apply_to_headers`), and `ByteSink` encoders
  (`parse_origin`, `parse_request_method`, `parse_request_headers`,
  `parse_allow_origin`, `parse_allow_credentials`, `parse_allow_methods`,
  `parse_allow_headers`, `parse_expose_headers`, `parse_max_age`,
  `encode_allow_credentials`, `encode_allow_methods`, `encode_header_names`,
  `encode_max_age`, `Origin`, `AccessControlAllowOrigin`, `CorsMethod`,
  `CorsMethods`, `CorsMethodMask`, `CorsHeaderList`, `CorsRequestHeaders`,
  `KnownHeaderMask`, `CorsError`).
- **`forwarded`**: Zero-copy, allocation-free RFC 7239 `Forwarded`,
  `X-Forwarded-*`, and RFC 9110 `Via` parsers and `ByteSink` formatters
  (`ForwardedIter`, `ForwardedElement`, `Node`, `NodeId`, `NodePort`,
  `XForwardedForIter`, `resolve_x_forwarded_for_client`,
  `parse_x_forwarded_host`, `parse_x_forwarded_proto`, `ViaIter`, `ViaHop`,
  `append_forwarded`, `append_x_forwarded_for`, `encode_x_forwarded_host`,
  `encode_x_forwarded_proto`, `append_via`, `ForwardedError`).
- **`link`**: Zero-copy, allocation-free RFC 8288 `Link` header parser,
  iterator, `rel` lookup, and `ByteSink` encoder (`Link`, `LinkValue`,
  `LinkParam`, `LinkIter`, `LinkParamsIter`, `parse_link`, `encode_link_value`,
  `LinkError`).
- **`content_disposition`**: Zero-copy, allocation-free RFC 6266 / RFC 8187
  `Content-Disposition` parser, fluent `const fn` builders
  (`ContentDisposition::new`, `inline`, `attachment`, `form_data`, `with_name`,
  `with_filename`, `with_filename_ext`), `filename*` extended-value decoder and
  injection-safe encoders (`encode_ext_value`, `encode_utf8_ext_value`,
  `ContentDisposition::encode_with_filename_utf8`, plus `encode_to_string` /
  `encode_with_filename_utf8_to_string` under `alloc`/`std`), and `ByteSink`
  encoder (`ContentDisposition`, `DispositionType`, `ExtValue`,
  `parse_content_disposition`, `DispositionError`).
- **`cookie`**: Zero-copy, allocation-free RFC 6265 `Cookie` and `Set-Cookie`
  header parsers, multi-header `Cookie` decoding for HTTP/2 & HTTP/3
  (`MultiCookieIter`, `parse_cookies_multi`, `find_cookie_multi`, plus
  `CombinableTypedHeader`-enabled `Cookies` / `CookiesIter` under `alloc`/`std`),
  typed `HttpDate` parsing for `Set-Cookie` `Expires` (`SetCookie::expires_date`,
  `is_expired_at`), RFC 6265 domain/path matching (`domain_matches`,
  `path_matches`, `default_path`, `SetCookie::matches_domain`,
  `matches_request_host`, `matches_path`), fluent `const fn` builders
  (`SetCookie::with_*`, `SetCookie::removal`), encoders (`Cookie`,
  `CookieIter`, `encode_cookies`, `SetCookie`, `SetCookie::parse`,
  `SetCookie::parse_strict`, `SameSite`, `parse_set_cookie`,
  `parse_set_cookie_strict`, `CookieError`), and the stateful alloc-backed
  RFC 6265 / 6265bis client **`CookieJar`** (`CookieJar`, `CookieJarLimits`,
  `StoredCookieRef`, `store_raw`, `store_set_cookie_with_psl`, `matching_cookies`,
  `write_cookie_header`, `write_cookie_header_for_api`, `purge_expired`,
  `clear_session_cookies`, with O(1) global oldest-entry eviction and DoS limits).
- **`uri`**: Zero-copy, allocation-free RFC 9112 §3.2 request-target and
  RFC 3986 authority parser, `UriBuilder`, query iterator and injection-safe
  query encoders (`QueryIter`, `QueryEncoder`, `encode_query_component`,
  `encode_query_pairs`, plus `QueryBuilder` under `alloc`/`std`), path
  normalizer, relative URI reference resolver (`resolve_reference`,
  `resolve_parsed_reference`, `resolve_reference_slice`, `resolve_reference_vec`),
  and percent-encoder/decoder (`parse_target`, `parse_target_bytes`,
  `parse_target_with_browser`, `parse_authority`, `parse_authority_bytes`,
  `parse_path_and_query`, `normalize_path`, `normalize_path_slice`,
  `normalize_path_cow`, `percent_decode`, `percent_decode_slice`,
  `percent_decode_cow`, `percent_encode`, `percent_encode_slice`,
  `percent_encode_cow`, `percent_encoded_len`, `EncodeSet`, `form_decode`,
  `form_decode_slice`, `form_decode_cow`, `UriBuilder`, `UriBuildError`,
  `UriResolveError`, `ParsedTarget`, `TargetForm`, `Authority`, `HostKind`,
  `PathAndQuery`, `Decoded`, `UriNormalizeError`).
- **`websocket`**: Zero-copy, allocation-free RFC 6455 WebSocket upgrade header
  parsers and `ByteSink` encoders (`Upgrade`, `UpgradeProtocol`, `UpgradeIter`,
  `SecWebSocketKey`, `SecWebSocketAccept`, `SecWebSocketVersion`,
  `SecWebSocketProtocol`, `SecWebSocketExtensions`, `WebSocketError`).
- **`browser_sec`**: Zero-copy, allocation-free browser security header codecs,
  Helmet-compatible hardened response defaults (`HardenedResponseHeaders`,
  `HardenedResponseHeaders::helmet_defaults`, `ResponseHead::apply_hardened_headers`),
  `PermissionsPolicy` / `PermissionsPolicyBuilder`, `ClearSiteData`, and W3C Fetch
  Metadata CSRF evaluator (`SecFetchSite`, `SecFetchMode`, `SecFetchDest`,
  `SecFetchUser`, `CrossOriginOpenerPolicy`, `CrossOriginEmbedderPolicy`,
  `CrossOriginResourcePolicy`, `XContentTypeOptions`, `XFrameOptions`,
  `ReferrerPolicy`, `OriginAgentCluster`, `XDnsPrefetchControl`,
  `XPermittedCrossDomainPolicies`, `evaluate_fetch_metadata`,
  `FetchMetadataDecision`, `BrowserSecError`).
- **`csp`**: Zero-copy, allocation-free W3C Content Security Policy Level 3
  `Content-Security-Policy` and `Content-Security-Policy-Report-Only` parsers,
  directive classifier (`CspDirective`), injection-safe streaming `CspBuilder`
  (with nonce/hash helpers and multi-policy `next_policy`), and Helmet-compatible
  strict baseline policy (`DEFAULT_STRICT_POLICY`, `encode_default_policy`,
  `CspError`).
- **`altsvc`**: Zero-copy, allocation-free RFC 7838 `Alt-Svc` header parser,
  iterator, and `ByteSink` encoders (`AltSvc`, `AltSvcEntry`, `AltSvcIter`,
  `encode_entries`, `AltSvcError`).
- **`baggage`**: Zero-copy, allocation-free W3C Baggage (`baggage`) parser,
  property lookup, and `ByteSink` encoder (`Baggage`, `BaggageMember`,
  `BaggageProperty`, `BaggagePropertyIter`, `parse_baggage`, `find_baggage`,
  `BaggageError`).
- **`cdn_cache`**: Zero-copy, allocation-free RFC 9213 `CDN-Cache-Control`,
  RFC 9211 `Cache-Status`, and `No-Vary-Search` Structured Field codecs
  (`CdnCacheControl`, `CacheStatus`, `CacheStatusEntry`, `CacheIdentifier`,
  `CacheStatusForward`, `parse_cache_status`, `encode_cache_status`,
  `NoVarySearch`, `NoVarySearchParams`, `NoVarySearchStringIter`,
  `CdnCacheError`).
- **`redirect`**: Cross-origin and TLS scheme-downgrade redirect origin parser,
  method rewriter, `Host` updater, and credential-stripping header sanitizer
  (`parse_uri_origin`, `classify_redirect`, `same_origin`, `is_scheme_downgrade`,
  `rewrite_redirect_method`, `format_host_for_uri`, `sanitize_redirect_headers`,
  `sanitize_redirect_headers_with_config`, `RedirectSanitizeConfig`,
  `RedirectRelation`, `RedirectError`).
- **Compiled O(1) `TrailerAllowlist` (re-exported at crate root)**:
  zero-allocation RFC 9110 §6.5.1 trailer allowlist (`TrailerAllowlist`,
  `TrailerAllowlistError`, `MAX_CUSTOM_ALLOWLIST`) shared with
  `marbhttp-body-secure` and `marbhttp-h2`.
- **`digest`**: Zero-copy, allocation-free RFC 9530 HTTP Digest header parsers
  and `ByteSink` encoders built on `sfv` (`ContentDigest`, `ReprDigest`,
  `WantContentDigest`, `WantReprDigest`, `UnencodedDigest`,
  `WantUnencodedDigest`, `is_deprecated_algorithm`, `DigestEntry`,
  `DigestPreference`, `DigestIter`, `WantDigestIter`, `encode_digests`,
  `encode_want_digests`, `DigestError`).
- **`client_cert`**: Zero-copy, allocation-free RFC 9440 `Client-Cert` and
  `Client-Cert-Chain` Structured Field Values parsers and `ByteSink` encoders
  (`ClientCert`, `ClientCertChain`, `ClientCertChainIter`, `ClientCertError`,
  `encode_client_cert`, `encode_client_cert_chain`).
- **`transcode`**: Zero-copy RFC 9110 §8.8.3/§14 & RFC 9111 §5.2.1.6/§5.2.2.6
  proxy transcoding invariants (`TranscodeMode`, `TranscodeError`,
  `has_no_transform`, `allows_transcode`, `is_weak_etag`, `is_valid_etag`,
  `weaken_etag`, `weaken_etag_header`, `strip_range_for_transcode`,
  `apply_response_transcode`).
- **`trace_context`**: Zero-copy, allocation-free W3C Trace Context
  `traceparent` and `tracestate` parsers, multi-header `CombinableTypedHeader`
  support, and `ByteSink` encoders (`Traceparent`, `Tracestate`,
  `MAX_TRACESTATE_MEMBERS`, `TraceContextError`).
- **`server_timing`**: Zero-copy, allocation-free W3C `Server-Timing` and
  `Timing-Allow-Origin` parsers and `ByteSink` encoders (`ServerTiming`,
  `ServerTimingMetric`, `ServerTimingIter`, `parse_server_timing`,
  `encode_server_timing`, `TimingAllowOrigin`, `encode_timing_allow_origin`,
  `ServerTimingError`).
- **`http_sig` & `sig_crypto`**: Zero-copy, allocation-free RFC 9421 HTTP Message
  Signatures (`Signature-Input`, `Signature`, and §2.5 signature-base
  canonicalization) built on `sfv` (`SignatureInput`, `SignatureInputEntry`,
  `Signature`, `SignatureEntry`, `ComponentId`, `DerivedComponent`,
  `SignatureParams`, `encode_signature_input`, `encode_signature`,
  `encode_signature_base`, `encode_signature_base_with`, `HttpSigError`), paired
  with `sig_crypto` pure-Rust SHA-256/512, RFC 9421 HMAC-SHA256/512, and Ed25519
  signing/verification.
- **`cache`**: Zero-dependency, `#![no_std]`-compatible RFC 9111 + RFC 9213 HTTP
  Cache Policy decision engine (`CacheOptions`, `CacheRequest`, `CacheResponse`,
  `CachePolicyMeta`, `RevalidationHeaders`, `ExpiresHeader`, `calculate_age`,
  `calculate_freshness_lifetime`, `vary_matches`, plus `alloc`/`std` `CachePolicy`
  and `RevalidationResult`).
- **`cond`**: Zero-copy, allocation-free RFC 9110 / RFC 9111 conditional and
  caching header codecs (`HttpDate`, `parse_http_date`, `EntityTag`, `parse_etag`,
  `RetryAfter`, `parse_retry_after`, `Preconditions`, `evaluate_preconditions`,
  `Vary`, `CacheControl`, `parse_cache_control`, `parse_age`).
- **`media`**: Zero-copy, allocation-free RFC 9110 §8.3 / §8.4 / §12.5 MIME type,
  `Content-Encoding`, and `Accept` / `Accept-Encoding` / `Accept-Language` content
  negotiation (`MediaType`, `MediaTypeBuilder`, `encode_media_type`, `Accept`,
  `AcceptEncoding`, `AcceptLanguage`, `ContentEncoding`, `ContentCoding`).
- **`compression_dict`**: Zero-copy, allocation-free RFC 9842 Compression Dictionary
  Transport header codecs (`Use-As-Dictionary`, `Available-Dictionary`,
  `Dictionary-ID`) and dictionary match evaluation.
- **`early_data`**: Zero-copy, allocation-free RFC 8470 `Early-Data: 1` and
  `425 Too Early` replay-safety evaluation helpers.
- **`pool`** (`alloc`/`std`): Sans-IO per-origin `ConnectionPool<T>`
  (`PoolConfig`, `ReuseOrder`, `AcquireOutcome`, `PoolStats`, `PoolError`) plus
  multiplexed H2/H3 pooling with bounded RFC 8336/9412 `ORIGIN`-frame
  connection coalescing (`max_coalesced_origins_per_conn`,
  `max_total_coalesced_origins`) without async runtime dependencies.
- **`proxy_status`**: Zero-copy, allocation-free RFC 9209 `Proxy-Status`
  Structured Field Values parser, error-type classifier, and `ByteSink` encoder.
- **`masque_ip`**: Zero-copy, allocation-free RFC 9484 CONNECT-IP capsule
  codecs, IPv4/IPv6 validation, TTL/Hop-Limit helpers, and ICMPv4/ICMPv6 error
  builders shared with `marbhttp-h3::masque`.
- **`ohttp`**: Zero-copy, allocation-free RFC 9458 Oblivious HTTP (`message/ohttp-req`
  / `message/ohttp-res`) encapsulation header, HPKE parameter, and key-config codecs.
- **`proto_shared`**: Shared pure-safe HTTP/2 & HTTP/3 protocol helpers
  (connection-header validation, origin/authority checks, and shared framing utilities)
  eliminating cross-crate duplication between `marbhttp-h2` and `marbhttp-h3`.
- **`webtransport`**: Shared WebTransport over HTTP/2 & HTTP/3 Extended CONNECT
  header builders, subprotocol negotiation (`encode_wt_available_protocols`,
  `parse_wt_available_protocols`, `negotiate_wt_protocol`), capsule type
  constants, and `OriginPolicy` / `check_same_origin` validation.
- **`origin`**: Shared RFC 8336 (HTTP/2) and RFC 9412 (HTTP/3) `ORIGIN` frame
  payload length validation and `ByteSink` / slice encoders (`payload_len`,
  `write_payload_into_slice`, `encode_payload_into`, `OriginEncodeError`).
- **`Extensions` (`alloc`/`std`, re-exported at crate root)**: lightweight
  type-erased per-request/response extension map (`Extensions::new`, `insert`,
  `get`, `get_mut`, `remove`, `clear`).
- **`hsts` (re-exported at crate root)**: Zero-allocation RFC 6797
  `Strict-Transport-Security` parser and encoder (`parse_hsts`,
  `StrictTransportSecurity`, `HstsError`).
- **`range` (re-exported at crate root)**: Zero-allocation `no_std` RFC 9110 §14.4
  `Content-Range` parser and formatter (`ContentRange`, `ResolvedByteRange`,
  `RangeError`, `parse_content_range`, `format_content_range`,
  `format_unsatisfied_content_range`).
- **`typed` (re-exported at crate root)**: Zero-dependency, `no_std`-compatible
  strongly-typed header codec bridge (`TypedHeader`, `CombinableTypedHeader`,
  `TypedHeaderName`, `TypedInsertError`, `decode_combined`) integrating with
  `HeaderIndex`, `HeaderMap`, `RequestHead`, and `ResponseHead`.
- **Outbound HTTP/1.1 head encoding & vectored I/O (`http1_encode`, re-exported at crate root)**:
  validated HTTP/1.1 request and response head encoders targeting any
  `ByteSink` (`encode_http1_request_head`, `encode_http1_response_head`,
  `canonical_reason`, `Http1EncodeError`, plus `encode_http1_request_head_map`
  and `encode_http1_response_head_map` under `alloc`/`std`), paired under `std`
  with `IoSlice` vectored head+body writers (`write_vectored_head_and_body`,
  `write_http1_request_vectored`, `write_http1_request_vectored_with`,
  `write_http1_response_vectored`, `write_http1_response_vectored_with`,
  `write_http1_request_map_vectored*`, `write_http1_response_map_vectored*`,
  and `Http1WriteError`).
- **Owned heads & hop-by-hop sanitization (`head`, `alloc`/`std`, re-exported at crate root)**:
  `RequestHead` and `ResponseHead` (implementing `PartialEq`/`Eq` with typed and
  raw header getters `typed_get`, `typed_try_get`, `typed_get_all`,
  `typed_get_combined`, `typed_try_get_combined`, `get_header`, `get_header_str`,
  `get_all_headers`), plus RFC 9110 §7.6.1 `sanitize_hop_by_hop` (also available
  as `HeaderMap::sanitize_hop_by_hop`, `RequestHead::sanitize_hop_by_hop`, and
  `ResponseHead::sanitize_hop_by_hop`).
- **`HeaderMap` & `Entry` API (`alloc`/`std`, re-exported at crate root)**:
  case-insensitive, validated header multimap (`HeaderMap`, `HeaderMap::with_seed`,
  `HeaderMap::with_capacity`, `HeaderMap::with_capacity_and_seed`, `capacity`,
  `reserve`, `shrink_to_fit`, `remove`, `remove_value`, `remove_all`,
  `take_first`, `try_from_iter`, `try_extend`, `FromIterator`, `Extend`,
  `IntoIterator`, `PartialEq`/`Eq`, `HeaderKey`, `HeaderMap::entry`, `Entry`,
  `Entry::and_modify`, `OccupiedEntry`, `VacantEntry`, `HeaderMapIter`,
  `HeaderMapIntoIter`, `HeaderMapDrain`, `HeaderMapKeys`, `HeaderMapValues`,
  `HeaderMapAllValues`, `HeaderMapStrValues`, `HeaderMapFlagsIter`,
  `HeaderMapIndexingIter`, plus `_is_h2_h3_connection_clean` for O(1) H2/H3
  connection-specific header rejection).
  Under `std`, custom-header hashing is seeded from `RandomState`; on `no_std`
  targets without ASLR handling untrusted input, construct with
  `HeaderMap::with_seed` using a CSPRNG-derived seed to prevent hash-flooding DoS.
- **O(1) known-header classification & indexing (`known_header`, re-exported at crate root)**:
  `KnownHeader`, `classify_known_header`, `HeaderIndex`,
  `IndexedHeaderValuesIter`, `is_hop_by_hop_header`, `is_hop_by_hop_known`,
  `is_protected_connection_target`, and `is_protected_forwarding_header`.
- **RFC 9218 Extensible Priority & RFC 9651 Structured Field Values (`priority` / `sfv`, re-exported at crate root)**:
  `ExtensiblePriority` and the `sfv` module (`parse_item`, `ListIter`,
  `DictIter`, `InnerList`, `Item`, `BareItem`, `Params`, `ParamsIter`,
  `encode_item`, `encode_list`, `encode_dict`, `encode_inner_list`,
  `encode_params`, `unescape_string`, `SfvError`).
- **Wire codec primitives (`prefixed_int`, `varint`, `capsule`, `IndexingMode`, re-exported at crate root)**:
  RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integers, RFC 9000 §16 QUIC VarInts,
  and RFC 9297 §3.2 HTTP Capsules.
- **`ByteSink`, `SliceSink`, & `BoundedVecSink` (`sink`, re-exported at crate root)**:
  zero-copy output abstraction shared across `marbhttp-body`, `marbhttp-h2`,
  and `marbhttp-h3`, with `SliceSink` for fixed buffers, `BoundedVecSink`
  for capped heap growth, and `impl ByteSink for Vec<u8>`
  (including safe `try_claim_slice` under `alloc`/`std`).

## Security contract

Rejects, each with its own `SecureError` variant: duplicate
Content-Length / Transfer-Encoding / Host, CL+TE together,
malformed CL/TE/Host/request-target/header name/value, TE not
chunked, TE on HTTP/1.0, Content-Length above
`max_content_length`, a request-target above `max_target`,
missing Host on HTTP/1.1, Host
authority mismatch, a Host whose final label is numeric in
form unless the whole Host is a canonical dotted-quad IPv4
address, a `Connection` header listing Content-Length,
Transfer-Encoding, or Host, underscore in a header name (strict mode)
and underscore-obscured security names (both `_` -> `-` and
`_` -stripping models, even in lenient mode), bare line endings, unexpected body (`1xx`/`204` responses with `Content-Length`
or `Transfer-Encoding`, `304` responses with `Transfer-Encoding`, and `CONNECT`
requests with `Content-Length` or `Transfer-Encoding`; `304 Not Modified` allows
`Content-Length` as RFC 9110 §15.4.5 representation metadata while still framing
as `NoBody` on the wire), too many leading empty lines, heads
and names/values over the configured limits. Also exports the shared `ByteSink`
trait and fixed-buffer `SliceSink` used across `marbhttp-body`, `marbhttp-h2`,
and `marbhttp-h3`. A request with
neither Content-Length nor Transfer-Encoding has an empty
body (RFC 9112 §6.3) and is accepted, for every method; an
empty port in a Host or authority (`example.com:`) is no
port (RFC 3986 port is *DIGIT), except that CONNECT still
requires a non-empty port. It does NOT read,
decode, or validate the body: that is `marbhttp-body-secure`.

## Tests

Integration suites are consolidated via `tests/integration.rs` across
`tests/cases/suite.rs`, `tests/cases/compact_framing_validator.rs`,
`tests/cases/cors_forwarded_auth.rs`, `tests/cases/browser_sec_and_cors.rs`,
`tests/cases/cookie_jar.rs`, `tests/cases/coverage_and_contracts.rs`,
`tests/cases/csp_and_codecs.rs`, `tests/cases/foundations_q01.rs`,
`tests/cases/hardening_perf_rfcs.rs`, `tests/cases/header_map_and_sfv.rs`,
`tests/cases/header_map_retain.rs`, `tests/cases/hot_paths_and_avx2.rs`,
`tests/cases/parity_codecs.rs`, `tests/cases/security_and_unwind_regressions.rs`,
`tests/cases/shared_primitives.rs`, `tests/cases/uri_cookie_sink.rs`,
`tests/cases/competitor_parity.rs`, `tests/cases/pool.rs`, and
`tests/cases/transcode.rs`, covering: duplicates, duplicate TE, CL+TE, TE policy,
Host rules, obscured names, tchar, value control, malformed CL/Host, metadata,
response rules, forged version, limits, CONNECT, the Connection-header vector
(legal tokens like keep-alive pass; only framing-header nominations are rejected),
HSTS, `HeaderMap` / `HeaderMap::with_seed` / capacity & removal ergonomics,
`RequestHead` / `ResponseHead` equality & typed getters, `sanitize_hop_by_hop`,
SFV, CORS, browser security headers & Helmet defaults, CSP, `Alt-Svc`, RFC 9530
Digest headers, W3C Trace Context, `ORIGIN` payload encoding, `Forwarded`, auth,
multi-header cookies, stateful `CookieJar`, typed `HttpDate` `Expires` & RFC 6265
domain/path matching, structured query and RFC 8187 `Content-Disposition` builders,
and URI normalization.
