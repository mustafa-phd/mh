# `marbhttp-header-secure` (38 Security, Caching, Negotiation, Extension, Pool, Crypto, OHTTP, MASQUE, Proxy-Status, WebTransport & Shared Codec Modules) — Technical Reference

Detailed reference for the **38 security, RFC 9111 caching, content negotiation, HTTP extension, connection-pool, cryptographic, RFC 9458 OHTTP, RFC 9484 MASQUE IP/ICMP, RFC 9209 Proxy-Status, WebSocket (`WsCloseHandshake`, RFC 6455/7692), WebTransport, and shared H2/H3 wire-codec modules** in `marbhttp-header-secure` at `HEAD` `4a204342` (post-PR `#1113`). Every module is `#![forbid(unsafe_code)]`, zero-dependency, and `#![no_std]`-compatible (with optional `alloc` conveniences where noted). See [`ref/marbhttp-header-secure.md`](./marbhttp-header-secure.md) for the crate-wide overview (`52` modules, `48,773` LOC) and [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) for the 14 core modules.

---

## Part 1: Module Map & Grouping

| Category | Modules (38 total) | RFC / Standard |
|---|---|---|
| **Caching, Conditionals & Media Negotiation (3)** | `cache`, `cond`, `media` | RFC 9111 HTTP Caching, RFC 9110 §5.6.7/§13/§12/§8.3 (HTTP-date, ETag, Preconditions, MediaType, Accept*) |
| **Auth, Cookies & Browser Security (7)** | `auth`, `cookie`, `cors`, `csp`, `browser_sec`, `hsts`, `redirect` | RFC 9110 §11, RFC 7617/6750/7616, RFC 6265bis, Fetch/CORS, CSP3, HSTS (RFC 6797) |
| **Integrity, Signatures, Crypto, Proxies, OHTTP & Transcode (9)** | `http_sig`, `sig_crypto`, `digest`, `forwarded`, `client_cert`, `transcode`, `proxy_status`, `masque_ip`, `ohttp` | RFC 9421, FIPS 180-4 / RFC 2104 / RFC 8032, RFC 9530, RFC 7239, RFC 9440, RFC 9110/9111, RFC 9209 (`Proxy-Status`), RFC 9484 (`CONNECT-IP`/ICMP), RFC 9458 (OHTTP) |
| **Observability, Caching, Dicts, 0-RTT & Pool (10)** | `trace_context`, `baggage`, `server_timing`, `cdn_cache`, `altsvc`, `link`, `content_disposition`, `compression_dict`, `early_data`, `pool` | W3C Trace Context / Baggage / Server Timing, RFC 9213/9211 + `No-Vary-Search`, RFC 7838, RFC 8288, RFC 6266/8187, RFC 9842, RFC 8470, RFC 8336/9412 ORIGIN coalescing |
| **Priorities, Upgrades, WebTransport & Origins (4)** | `priority` (`sfv`), `websocket`, `webtransport`, `origin` | RFC 9218, RFC 8941/9651 (SFV), RFC 6455, draft-ietf-webtrans-http2 / http3, RFC 8336/9412 |
| **Shared Binary HTTP & H2/H3 Wire Primitives (5)** | `binary_http`, `proto_shared`, `codec`, `base64`, `huffman` | RFC 9113/9114/9204/9218/9297/7541 (shared by `marbhttp-h2` & `marbhttp-h3`) |

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/cache.rs` (2,159 lines) — RFC 9111 HTTP Caching (Re-exported by `marbhttp-header::cache`)
- **Two-tier `no_std` / `alloc` design**:
  - `CacheOptions` (`cache.rs:81`): Shared vs private cache, heuristic fraction, `max_stored_bytes`.
  - `CachePolicyMeta` (`cache.rs:1184`, core-only): Evaluates storability, `calculate_age`, `calculate_freshness_lifetime` (explicit `s-maxage`/`max-age`/`Expires`/RFC 9213 `CDN-Cache-Control` + heuristic `10%` of `Date - Last-Modified`), `stale`, `time_to_live`, `is_immutable`, `stale_while_revalidate`, `stale_if_error`, `satisfies_freshness`.
  - `CachePolicy` (`cache.rs:1733`, `#[cfg(feature = "alloc")]`): Owns stored `ETag`, single-pass `Vary` header snapshots, `matches_request` (`vary_matches`), `satisfies_without_revalidation`, `satisfies_on_error`, `revalidation_headers` (`RevalidationHeaders`), and `revalidated_policy` / `revalidated_policy_at` -> `RevalidationResult`.

### 2. `src/cond.rs` (696 lines) — RFC 9110 Conditionals, HTTP-Dates, ETags & `Cache-Control` (Re-exported by `marbhttp-header::cond`)
- **Types & Functions**: `HttpDate` (IMF-fixdate / RFC 850 / asctime parsing & formatting), `EntityTag<'a>` (`cond.rs:89`, weak/strong comparison), `If-Match` / `If-None-Match`, `RetryAfter`, `Preconditions`, `evaluate_preconditions` (`cond.rs:301`, RFC 9110 §13.2.2), and `CacheControl` (`cond.rs:412`, directive parser & encoder).

### 3. `src/media.rs` (2,194 lines) — Content Negotiation & Media Types (Re-exported by `marbhttp-header::media`)
- **`ContentCoding` & `AcceptEncoding`** (`media.rs:40`): Bitmask/q-value parser and `ByteSink` encoder for `gzip`, `deflate`, `br`, `zstd`, `identity`, `*`.
- **`MediaType<'a>` & `MediaParamsIter<'a>`** (`media.rs:488`): Zero-copy RFC 9110 §8.3.1 media type parser (`parse_media_type`, `charset`, `boundary`, `param`, `param_unescaped`, `unescape_quoted_param`, `encode`, `format_into`).
- **`ContentEncoding<'a>`** (`media.rs:1951`) & **`MediaTypeBuilder`** (`media.rs:2095`): Zero-copy `Content-Encoding` token list parser/encoder and `ByteSink`-backed media type builder.
- **Content negotiation**: `MediaRange<'a>`, `LanguageRange<'a>`, `Accept<'a>`, `AcceptLanguage<'a>`, and pre-indexed `OfferedMedia<'a>` / `OfferedLanguages<'a>` for O(1)-bucketed `negotiate_offered`.

### 4. `src/auth.rs` (964 lines) — HTTP Authentication (RFC 9110 §11, Basic/Bearer/Digest)
- **Types**: `AuthScheme<'a>`, `AuthParam<'a>`, `AuthParamIter<'a>`, `AuthPayload<'a>`, `Credentials<'a>`, `BasicCredentials<'a>`, `Challenge<'a>`, `ChallengeIter<'a>`, `ZeroizeBuf<const N: usize>`.
- **Functions**: `parse_authorization`, `decode_basic_into` (constant-time Base64 via `base64.rs`), `zeroize_bytes`, `parse_challenges`, `parse_auth_params_each`, `is_valid_token68`, `unescape_quoted`, `unescape_value`, `encode_basic`, `encode_bearer`, `encode_challenge`, `encode_challenge_token68`, `encode_challenge_params`.

### 5. `src/cookie.rs` (2,699 lines) — RFC 6265bis Cookies & `CookieJar`
- **Core (`no_std`) types**: `Cookie<'a>`, `Cookies<'a>`, `CookieIter<'a>`, `MultiCookieIter<'a, I>`, `SetCookie<'a>`, `HttpDate`.
- **Security validation**: `SetCookie::validate_security` enforces `__Secure-` (requires `Secure`) and `__Host-` (requires `Secure`, `Path=/`, no `Domain`) prefixes, plus `SameSite=None` -> `Secure`.
- **`CookieJar` (`alloc`)**: Full client-side cookie store backed by unified `KeyValTable<V>` with CHIPS partition keys, SameSite request contexts, adaptive keyed indexing, and O(1) oldest-entry eviction.

### 6. `src/cors.rs` (1,640 lines) — Fetch / CORS Policy Engine & Headers
- **Types & Functions**: `Origin<'a>`, `AccessControlAllowOrigin<'a>`, `CorsMethod<'a>`, `CorsMethodMask`, `CorsMethods<'a>`, `KnownHeaderMask`, `CorsRequestHeaders<'a>`, `CorsHeaderList<'a>`, compiled CORS policy evaluator (`CorsPolicy`), `parse_origin`, `parse_allow_origin`, `parse_allow_credentials`, `encode_allow_credentials`, `parse_max_age`, `encode_max_age`, `parse_request_method`.

### 7. `src/csp.rs` (772 lines) — Content Security Policy (CSP3)
- **Types**: `CspError`, `CspDirective`, `CspKeyword`, `CspHashAlgorithm`, `CspSource<'a>`, `CspDirectiveEntry<'a>`, `CspPolicy<'a>`, `ContentSecurityPolicy`, `ContentSecurityPolicyReportOnly`, `CspBuilder`.
- **Constants**: `DEFAULT_STRICT_POLICY: &[u8]` (`csp.rs:762`).

### 8. `src/browser_sec.rs` (753 lines) — Fetch Metadata, Isolation & Helmet Defaults
- **Typed Enums**: `SecFetchSite`, `SecFetchMode`, `SecFetchDest`, `SecFetchUser`, `CrossOriginOpenerPolicy`, `CrossOriginEmbedderPolicy`, `CrossOriginResourcePolicy`, `XContentTypeOptions`, `XFrameOptions`, `ReferrerPolicy`, `OriginAgentCluster`, `XDnsPrefetchControl`, `XPermittedCrossDomainPolicies`.
- **`ClearSiteData`** & **`PermissionsPolicy<'a>`**: Bitflag struct and stack-allocated `PermissionsPolicyBuilder<'a, const N: usize = 16>`.

### 9. `src/hsts.rs` (227 lines) — HTTP Strict Transport Security (RFC 6797)
- **Types & Functions**: `StrictTransportSecurity`, `parse_hsts`, `HstsError`. Rejects duplicate directives and invalid quoted values per RFC 6797 §6.1.

### 10. `src/redirect.rs` (395 lines) — Safe Redirect Classification & Header Sanitization
- **Types & Functions**: `RedirectError`, `RedirectRelation`, `RedirectMethodRewrite<'a>`, `UriOrigin<'a>`, `RedirectSanitizeConfig`, `parse_uri_origin`, `same_origin`, `is_scheme_downgrade`, `classify_redirect`, `rewrite_redirect_method`, `sanitize_redirect_headers`, `sanitize_redirect_headers_with_config`.

### 11. `src/http_sig.rs` (1,232 lines) — RFC 9421 HTTP Message Signatures
- **Types**: `HttpSigError`, `DerivedComponent`, `ComponentId<'a>`, `SignatureParams<'a>`, `SignatureInputEntry<'a>`, `ComponentIter<'a>`, plus single-pass `Signature-Input` / `Signature` header codecs and canonical §2.5 signature-base builder.

### 12. `src/sig_crypto.rs` (1,208 lines) — Pure-Rust Constant-Time SHA-256/512, HMAC-SHA256/512 & Ed25519
- **Purpose**: Zero-dependency, `#![forbid(unsafe_code)]`, `no_std` cryptographic primitives backing RFC 9421 signing/verification and `marbhttp-body::digest` SHA-256/512 delegation.
- **Functions & Hardening**: `ct_eq` (`sig_crypto.rs:26`), streaming `Sha256` / `Sha512` (with SHA-2 buffer zeroization on drop/finalize), `hmac_sha256` / `verify_hmac_sha256` / `hmac_sha512` / `verify_hmac_sha512`, Curve25519 field/point arithmetic, and hardened RFC 8032 Ed25519 (`ed25519_public_key`, `ed25519_sign`, `ed25519_verify` at `sig_crypto.rs:1185`).

### 13. `src/digest.rs` (418 lines) — RFC 9530 HTTP Digest Fields & `Unencoded-Digest`
- **Functions & Types**: `is_deprecated_algorithm` (`digest.rs:55`), `DigestError`, `DigestEntry<'a>`, `DigestPreference<'a>`, `DigestIter<'a>`, `WantDigestIter<'a>`, `ContentDigest`, `ReprDigest`, `WantContentDigest`, `WantReprDigest`, `UnencodedDigest` (`digest.rs:351`), and `WantUnencodedDigest` (`digest.rs:372`).

### 14. `src/forwarded.rs` (1,132 lines) — RFC 7239 `Forwarded`, `X-Forwarded-*`, `Via` & CIDR
- **Types & CIDR matching**: `NodeId<'a>`, `NodePort<'a>`, `Node<'a>`, `ForwardedElement<'a>`, `ForwardedIter<'a>`, `XForwardedForIter<'a>`, `ViaHop<'a>`, `ViaIter<'a>`, `Ipv4Cidr`, `Ipv6Cidr`, `IpCidr`, `parse_ipv4_addr`, `parse_ipv6_addr`.

### 15. `src/client_cert.rs` (251 lines) — RFC 9440 `Client-Cert` & `Client-Cert-Chain`
- **Types & Functions**: `ClientCertError`, `ClientCert<'a>`, `ClientCertChain<'a>`, `ClientCertChainIter<'a>`, `encode_client_cert`, `encode_client_cert_chain`.

### 16. `src/transcode.rs` (951 lines) — RFC 9110/9111 Proxy Transcoding Invariants & Negotiation
- **Types & Functions**: `TranscodeError`, `TranscodeMode`, `TranscodeEncoding`, `TranscodeGuardReason`, `TranscodePolicy`, `TranscodeRequest<'a>`, `TranscodeAction`, `TranscodeHeaderUpdates`, `TranscodePlan`, `AcceptEncoding` (wrapped zero-cost by `marbhttp-body::transcode::AcceptEncoding::{from_inner, as_inner, into_inner}` & `From` impls), `has_no_transform`, `allows_transcode`, `weaken_etag`, `strip_range_for_transcode`, `apply_response_transcode`, `negotiate_transcoding`.

### 17. `src/proxy_status.rs` (772 lines, Wave 122-B) — RFC 9209 `Proxy-Status` HTTP Header Field
- **Constants & Bounds (`proxy_status.rs:35–43`)**: `PROXY_STATUS_HEADER` (`b"proxy-status"`), `MAX_PROXY_STATUS_ENTRIES = 64`, `MAX_PROXY_STATUS_HEADER_LEN = 8192`, `MAX_PROXY_STATUS_PARAMS = 16`, `MAX_PROXY_STATUS_PARAM_LEN = 1024`.
- **Types & Codecs**: `ProxyStatusError` (`proxy_status.rs:48`), `ProxyErrorType`, `ProxyId<'a>` (`proxy_status.rs:171`), `ProxyStatusEntry<'a>` (`proxy_status.rs:192`), `encode_proxy_status_entry` (`proxy_status.rs:404`), `encode_proxy_status` (`proxy_status.rs:411`), and `parse_proxy_status` (`proxy_status.rs:762`). Reused across HTTP/1.1, HTTP/2, and `marbhttp-h3/src/masque.rs:380–410`.

### 18. `src/masque_ip.rs` (797 lines, Wave 122-B) — RFC 9484 `CONNECT-IP` Packet & ICMP Helpers
- **Types & Constants**: `AssignedAddress` (`masque_ip.rs:24`), `IpAddressRange` (`masque_ip.rs:35`), `is_valid_ip_prefix` (`masque_ip.rs:82`), `ip_addr_to_u128_bits` (`masque_ip.rs:93`), `IpPacketInfo` (`masque_ip.rs:99`), ICMPv4/ICMPv6 protocol/type/code/MTU constants (`masque_ip.rs:136–154`).
- **Checksums, Validation & Builders**: `ipv4_checksum` (`masque_ip.rs:172`), `icmpv6_checksum` (`masque_ip.rs:183`), `Icmpv4Error` (`masque_ip.rs:189`), `Icmpv6Error` (`masque_ip.rs:221`), `build_icmpv4_error` (`masque_ip.rs:290`), `build_icmpv6_error` (`masque_ip.rs:321`), `IcmpErrorInfo` (`masque_ip.rs:331`), `parse_icmp_error_packet` (`masque_ip.rs:373`), `validate_tunneled_icmp_error` (`masque_ip.rs:396`), `validate_ip_packet` (`masque_ip.rs:404`), and `decrement_ip_ttl` (`masque_ip.rs:410`). Re-exported by `marbhttp-h3/src/masque.rs:117`.

### 19. `src/ohttp.rs` (551 lines, Wave 122-B) — RFC 9458 Oblivious HTTP (OHTTP) Wire Codec
- **Constants (`ohttp.rs:36–48`)**: `MEDIA_TYPE_OHTTP_REQ` (`message/ohttp-req`), `MEDIA_TYPE_OHTTP_RES` (`message/ohttp-res`), `MEDIA_TYPE_OHTTP_KEYS` (`application/ohttp-keys`), `OHTTP_REQUEST_INFO_LABEL`, `OHTTP_RESPONSE_KEY_LABEL`, `OHTTP_RESPONSE_NONCE_LABEL`, `OHTTP_RESPONSE_EXPORT_LABEL`.
- **HPKE & Key Configuration**: `OhttpError` (`ohttp.rs:53`), `HpkeKemId` (`ohttp.rs:106`), `HpkeKdfId` (`ohttp.rs:154`), `HpkeAeadId` (`ohttp.rs:189`), `ohttp_response_nonce_len` (`ohttp.rs:241`), `OhttpSymmetricSuite` (`ohttp.rs:247`), `OhttpKeyConfig<'a>` (`ohttp.rs:293`), `parse_key_config` (`ohttp.rs:318`), `encode_key_config` (`ohttp.rs:370`), `parse_key_configs` (`ohttp.rs:409`), `encode_key_configs` (`ohttp.rs:428`).
- **Encapsulated Messages**: `OhttpEncapsulatedRequest<'a>` (`ohttp.rs:434`), `parse_encapsulated_request` (`ohttp.rs:450`), `encode_encapsulated_request` (`ohttp.rs:494`), `encode_request_info` (`ohttp.rs:500`), `OhttpEncapsulatedResponse<'a>` (`ohttp.rs:513`), `parse_encapsulated_response` (`ohttp.rs:521`), `encode_encapsulated_response` (`ohttp.rs:549`).

### 20. `src/trace_context.rs` (390 lines) — W3C Trace Context
- **Constants & Types**: `MAX_TRACESTATE_MEMBERS` (`32`), `TraceContextError`, `Traceparent`, `Tracestate<'a>`.

### 21. `src/baggage.rs` (366 lines) — W3C Baggage
- **Types & Functions**: `BaggageError`, `BaggageProperty<'a>`, `BaggagePropertyIter<'a>`, `BaggageMember<'a>`, `BaggageIter<'a>`, `Baggage<'a>`, `parse_baggage`, `find_baggage`, `encode_baggage`.

### 22. `src/server_timing.rs` (528 lines) — W3C `Server-Timing` & `Timing-Allow-Origin`
- **Types & Functions**: `ServerTimingError`, `ServerTimingMetric<'a>`, `ServerTiming<'a>`, `ServerTimingIter<'a>`, `parse_server_timing`, `encode_server_timing`, `TimingAllowOrigin<'a>`, `encode_timing_allow_origin`.

### 23. `src/cdn_cache.rs` (1,110 lines) — RFC 9213 `CDN-Cache-Control`, RFC 9211 `Cache-Status` & `No-Vary-Search`
- **Types**: `CdnCacheError`, `CdnCacheControl`, `CacheIdentifier<'a>`, `CacheStatusForward`, `CacheStatusEntry<'a>`, `NoVarySearchParams<'a>`, `NoVarySearchStringIter<'a>`, `NoVarySearch<'a>`.

### 24. `src/altsvc.rs` (938 lines) — RFC 7838 `Alt-Svc`
- **Types & Functions**: `AltSvcError`, `AltSvcEntry<'a>`, `AltSvcIter<'a>`, `AltSvc<'a>`, `encode_entries`, plus `alloc` `AltSvcCache`.

### 25. `src/link.rs` (423 lines) — RFC 8288 `Link`
- **Types & Functions**: `LinkParam<'a>`, `LinkParamsIter<'a>`, `LinkValue<'a>`, `LinkIter<'a>`, `Link<'a>`, `parse_link`, `parse_link_each`, `encode_link_value`.

### 26. `src/content_disposition.rs` (657 lines) — RFC 6266 / RFC 8187 `Content-Disposition`
- **Types & Functions**: `ExtValue<'a>`, `ContentDisposition<'a>`, `ContentDispositionBuilder`, `encode_ext_value`, `encode_utf8_ext_value`, `parse_content_disposition`.

### 27. `src/compression_dict.rs` (1,033 lines) — RFC 9842 Compression Dictionary Transport Headers
- **Constants & Types**: `MAX_DICTIONARY_ID_LEN` (`compression_dict.rs:32`), `UseAsDictionary<'a>` (`compression_dict.rs:81`), `AvailableDictionary<'a>` (`compression_dict.rs:235`), `DictionaryId<'a>` (`compression_dict.rs:283`), plus `DictionaryMatchPolicy` and normalized URLPattern matching helpers. Pairs with `marbhttp-body/src/codec.rs` (`DcbEncoder`/`DcbDecoder`, `DczEncoder`/`DczDecoder`).

### 28. `src/early_data.rs` (299 lines) — RFC 8470 Using Early Data in HTTP (0-RTT Replay Policy)
- **Constants & Types**: `EARLY_DATA_HEADER_NAME`, `TOO_EARLY_STATUS` (`425`), `EarlyData`, `EarlyDataError`, `TooEarlyReason`, `EarlyDataDecision`, `EarlyDataRequest<'a>`, `EarlyDataPolicy`. Re-exported and integrated by `marbhttp-h2` and `marbhttp-h3`.

### 29. `src/pool.rs` (2,059 lines, `alloc`) — Sans-IO Per-Origin `ConnectionPool<T>` & Multiplexed ORIGIN Coalescing
- **Types**: `PoolKey`, `PoolKeyRef<'a>`, `ReuseOrder`, `PoolError`, `PoolConfig` (`max_coalesced_origins_per_conn` at `pool.rs:296`, `max_total_coalesced_origins` at `pool.rs:298`), `DialOutcome`, `DialFinishOutcome<T>`, `AcquireOutcome<T>`, `PoolStats`, `MuxConnId`, `MuxConnState`, `MuxAcquireOutcome`, `MuxReleaseOutcome<T>`, `MuxPoolStats`, `AltSvcPoolDecision`.
- **`ConnectionPool<T>`** (`pool.rs:700`): Generic sans-IO connection pool with bounded RFC 8336 / RFC 9412 `ORIGIN`-frame coalescing, also backing `TokioH2ClientPool` and `QuinnH3ClientPool`.

### 30. `src/priority.rs` (1,799 lines) — RFC 9218 `ExtensiblePriority` & RFC 9651 `sfv`
- **`pub mod sfv`**: Zero-copy Structured Field Values parser & encoder (`BareItem`, `Params`, `Item`, `InnerList`, `ListMember`, `ListIter`, `DictIter`, `parse_item`, Date & Display String RFC 9651 support with strict provenance).
- **`ExtensiblePriority`**: RFC 9218 urgency (`0..=7`, default `3`) and incremental (`bool`) parser/encoder.

### 31. `src/websocket.rs` (888 lines) — RFC 6455 WebSocket Upgrade & SHA-1
- **Types**: `UpgradeProtocol<'a>`, `Upgrade<'a>`, `SecWebSocketKey`, `SecWebSocketAccept` (built-in pure-Rust SHA-1), `SecWebSocketVersion`, `SecWebSocketProtocol<'a>`, `SecWebSocketExtensions<'a>`.

### 32. `src/webtransport.rs` (591 lines) — Shared WebTransport Handshake, Flow-Control, Capsules & Origin Validation
- **Constants & Functions**: `PROTOCOL_WEBTRANSPORT` (`webtransport.rs:30`), 14 WebTransport capsule type constants (`webtransport.rs:42–68`), `encode_wt_available_protocols` (`webtransport.rs:111`), `parse_wt_available_protocols` (`webtransport.rs:148`), `negotiate_wt_protocol` (`webtransport.rs:168`), `webtransport_request_headers*` (`webtransport.rs:195–201`), `origins_match_tuple` (`webtransport.rs:219`), `check_same_origin` (`webtransport.rs:227`), `OriginPolicy` (`webtransport.rs:241`), `validate_origin_policy` (`webtransport.rs:323`).
- **Shared Session & Flow-Control State (`webtransport.rs:337–591`, Wave 122-B)**: `WebTransportStreamDir` (`webtransport.rs:337`), `WebTransportSessionState` (`webtransport.rs:346`), `wt_stream_is_client`/`wt_stream_is_bidi`/`wt_stream_dir` (`webtransport.rs:357–369`), `advance_flow_counter` (`webtransport.rs:379`), `WT_FC_DATA`/`WT_FC_BIDI`/`WT_FC_UNI` (`webtransport.rs:387–391`), `WtFcMetric` (`webtransport.rs:395`), and `WtFlowControlState` (`webtransport.rs:418`), shared by `marbhttp-h2` and `marbhttp-h3`.

### 33. `src/origin.rs` (140 lines) — RFC 8336 / RFC 9412 `ORIGIN` Frame Payload
- **Types & Functions**: `OriginEncodeError`, `payload_len`, `write_payload_into_slice`, `encode_payload_into`. Shared by `marbhttp-h2` and `marbhttp-h3`.

### 34. `src/binary_http.rs` (2,155 lines, `#[doc(hidden)]`) — Shared H2/H3 Semantic Validator
- **Types & Functions**: `RequestMethod`, `BodyTracker`, `OutboundHeaderValidator`, `validate_request`, `validate_request_ex`, `validate_response`, `validate_response_ex`, `validate_trailers`, `validate_trailers_allowlist`, `is_valid_strict_header_name`, `is_valid_strict_header_value`, `is_sensitive_header`, `is_forbidden_header_name`.

### 35. `src/proto_shared.rs` (2,068 lines, `#[doc(hidden)]`, `alloc`, Wave 122-B) — Shared H2/H3 Scheduling, Cache & HeaderMap Primitives
- **Scheduling (`proto_shared.rs:25–457`)**: `UrgencyBuckets<K>` (`proto_shared.rs:25`), `PendingRecheckAction` (`proto_shared.rs:101`), `StreamSelectAction` (`proto_shared.rs:112`), `SchedState` (`proto_shared.rs:124`), `SlabPriorityScheduler<K>` (`proto_shared.rs:146`) — single O(1) RFC 9218 scheduler shared by `marbhttp-h2/src/sched.rs` (`K = u32`) and `marbhttp-h3/src/conn_state.rs` (`K = u64`).
- **Connection & Cache Data Structures (`proto_shared.rs:458–1990`)**: `CursorBuf` (`proto_shared.rs:458`), `SeededDirectDir` (`proto_shared.rs:602`), `BlockedQueue<T>` (`proto_shared.rs:726`), `InactiveLruTable<T>` (`proto_shared.rs:817`), `Lru4` / `Lru4SectionArena` (`proto_shared.rs:918–1005`), `swar_match_u16x4` / `swar_set_u16x4` (`proto_shared.rs:1173–1181`), `eq_bounded` / `fast_tail_hash` / `TailCacheEntry` (`proto_shared.rs:1214–1268`), `SecKv` / `EncSecSlot` / `ValWireTable` / `TemplateSet<T>` (`proto_shared.rs:1396–1882`).
- **Zero-Copy `HeaderMap` Stack Helpers (`proto_shared.rs:1991–2068`)**: `for_each_header_map_entry` (`proto_shared.rs:1991`) and `with_header_map_stack` (`proto_shared.rs:2025`) feeding HPACK/QPACK encoders without heap copies.

### 36. `src/codec.rs` (1,016 lines) — Shared Wire Codecs (`prefixed_int`, `varint`, `capsule`)
- **Submodules**: `pub mod prefixed_int` (RFC 7541 / RFC 9204), `pub mod varint` (RFC 9000), `pub mod capsule` (RFC 9297 `RawCapsuleReader`), plus `IndexingMode`, `StageBufN<N>`, `OriginPayloadIter`, `fast_hash_slice`, `fast_hash_pair`.

### 37. `src/base64.rs` (445 lines, `#[doc(hidden)]`) — Constant-Time Base64 & Base64url
- **Standard Base64 (constant-time)**: `ct_val`, `ct_enc`, `decode_standard_ct`, `encode_standard`, `is_valid_standard`, `is_valid_csp_token`.
- **Base64url (no-pad)**: `encode_url_nopad_into`, `decode_url_nopad_into`, `*_into_sink`.

### 38. `src/huffman.rs` (1,009 lines, `#[doc(hidden)]`) — RFC 7541 Appendix B Huffman Codec
- **Tables & Functions**: `HUFFMAN_CODES`, `HUFFMAN_LENS`, `HUFFMAN_ENC`, compact multi-bit fast decode table (`TABLES: HuffmanTables`), `huffman_encoded_len`, `huffman_encode*`, `huffman_decode*`. Rejects non-all-1s EOS padding, padding > 7 bits, and explicit EOS symbol (`256`). Shared by `marbhttp-h2` and `marbhttp-h3`.
