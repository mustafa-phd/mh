# `marbhttp-header-secure` (34 Security, Caching, Negotiation, Extension, Pool, Crypto, WebTransport & Codec Modules) — Technical Reference

Detailed reference for the **34 security, RFC 9111 caching, content negotiation, HTTP extension, connection-pool, cryptographic, WebTransport, and wire-codec modules** in `marbhttp-header-secure` at `HEAD` `0bdc985`. Every module is `#![forbid(unsafe_code)]`, zero-dependency, and `#![no_std]`-compatible (with optional `alloc` conveniences where noted). See [`ref/marbhttp-header-secure.md`](./marbhttp-header-secure.md) for the crate-wide overview and [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) for the 14 core modules.

---

## Part 1: Module Map & Grouping

| Category | Modules (34 total) | RFC / Standard |
|---|---|---|
| **Caching, Conditionals & Media Negotiation (3)** | `cache`, `cond`, `media` | RFC 9111 HTTP Caching, RFC 9110 §5.6.7/§13/§12/§8.3 (HTTP-date, ETag, Preconditions, MediaType, Accept*) |
| **Auth, Cookies & Browser Security (7)** | `auth`, `cookie`, `cors`, `csp`, `browser_sec`, `hsts`, `redirect` | RFC 9110 §11, RFC 7617/6750/7616, RFC 6265bis, Fetch/CORS, CSP3, HSTS (RFC 6797) |
| **Integrity, Signatures, Crypto, Proxies & Transcode (6)** | `http_sig`, `sig_crypto`, `digest`, `forwarded`, `client_cert`, `transcode` | RFC 9421, FIPS 180-4 / RFC 2104 / RFC 8032 (SHA-256/512, HMAC-SHA256/512, Ed25519), RFC 9530, RFC 7239, RFC 9440, RFC 9110 §8.8.3/§14 & RFC 9111 §5.2 |
| **Observability, Caching, Dicts, 0-RTT & Pool (10)** | `trace_context`, `baggage`, `server_timing`, `cdn_cache`, `altsvc`, `link`, `content_disposition`, `compression_dict`, `early_data`, `pool` | W3C Trace Context / Baggage / Server Timing, RFC 9213/9211 + `No-Vary-Search`, RFC 7838, RFC 8288, RFC 6266/8187, RFC 9842, RFC 8470, RFC 8336/9412 ORIGIN coalescing |
| **Priorities, Upgrades, WebTransport & Origins (4)** | `priority` (`sfv`), `websocket`, `webtransport`, `origin` | RFC 9218, RFC 8941/9651 (SFV), RFC 6455, draft-ietf-webtrans-http2 / http3, RFC 8336/9412 |
| **Shared Binary HTTP & Wire Codecs (4)** | `binary_http`, `codec`, `base64`, `huffman` | RFC 9113/9114/9204/9297/7541 (shared by `marbhttp-h2` & `marbhttp-h3`) |

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/cache.rs` (2,149 lines) — RFC 9111 HTTP Caching (Re-exported by `marbhttp-header::cache`)
- **Two-tier `no_std` / `alloc` design**:
  - `CacheOptions` (`cache.rs:81`): Shared vs private cache, heuristic fraction, `max_stored_bytes`.
  - `CachePolicyMeta` (`cache.rs:1146`, core-only): Evaluates storability, `calculate_age`, `calculate_freshness_lifetime` (explicit `s-maxage`/`max-age`/`Expires`/RFC 9213 `CDN-Cache-Control` + heuristic `10%` of `Date - Last-Modified`), `stale`, `time_to_live`, `is_immutable`, `stale_while_revalidate`, `stale_if_error`, `satisfies_freshness`.
  - `CachePolicy` (`cache.rs:1725`, `#[cfg(feature = "alloc")]`): Owns stored `ETag`, single-pass `Vary` header snapshots, `matches_request` (`vary_matches`), `satisfies_without_revalidation`, `satisfies_on_error`, `revalidation_headers` (`RevalidationHeaders`), and `revalidated_policy` / `revalidated_policy_at` -> `RevalidationResult`.

### 2. `src/cond.rs` (696 lines) — RFC 9110 Conditionals, HTTP-Dates, ETags & `Cache-Control` (Re-exported by `marbhttp-header::cond`)
- **Types & Functions**: `HttpDate` (IMF-fixdate / RFC 850 / asctime parsing & formatting), `EntityTag<'a>` (`cond.rs:89`, weak/strong comparison), `If-Match` / `If-None-Match`, `RetryAfter`, `Preconditions`, `evaluate_preconditions` (`cond.rs:301`, RFC 9110 §13.2.2), and `CacheControl` (`cond.rs:412`, directive parser & encoder).

### 3. `src/media.rs` (2,194 lines) — Content Negotiation & Media Types (Re-exported by `marbhttp-header::media`)
- **`ContentCoding` & `AcceptEncoding`** (`media.rs:40`): Bitmask/q-value parser and `ByteSink` encoder for `gzip`, `deflate`, `br`, `zstd`, `identity`, `*`.
- **`MediaType<'a>` & `MediaParamsIter<'a>`** (`media.rs:488`): Zero-copy RFC 9110 §8.3.1 media type parser (`parse_media_type`, `charset`, `boundary`, `param`, `param_unescaped`, `unescape_quoted_param`, `encode`, `format_into`).
- **`ContentEncoding<'a>`** (`media.rs:1951`) & **`MediaTypeBuilder`** (`media.rs:2095`): Zero-copy `Content-Encoding` token list parser/encoder and `ByteSink`-backed media type builder.
- **Content negotiation**: `MediaRange<'a>`, `LanguageRange<'a>`, `Accept<'a>`, `AcceptLanguage<'a>`, and pre-indexed `OfferedMedia<'a>` / `OfferedLanguages<'a>` for O(1)-bucketed `negotiate_offered`.

### 4. `src/auth.rs` (959 lines) — HTTP Authentication (RFC 9110 §11, Basic/Bearer/Digest)
- **Types**: `AuthScheme<'a>`, `AuthParam<'a>`, `AuthParamIter<'a>`, `AuthPayload<'a>`, `Credentials<'a>`, `BasicCredentials<'a>`, `Challenge<'a>`, `ChallengeIter<'a>`, `ZeroizeBuf<const N: usize>`.
- **Functions**: `parse_authorization`, `decode_basic_into` (constant-time Base64 via `base64.rs`), `zeroize_bytes`, `parse_challenges`, `parse_auth_params_each`, `is_valid_token68`, `unescape_quoted`, `unescape_value`, `encode_basic`, `encode_bearer`, `encode_challenge`, `encode_challenge_token68`, `encode_challenge_params`.

### 5. `src/cookie.rs` (2,700 lines) — RFC 6265bis Cookies & `CookieJar`
- **Core (`no_std`) types**: `Cookie<'a>`, `Cookies<'a>`, `CookieIter<'a>`, `MultiCookieIter<'a, I>`, `SetCookie<'a>`, `HttpDate`.
- **Security validation**: `SetCookie::validate_security` enforces `__Secure-` (requires `Secure`) and `__Host-` (requires `Secure`, `Path=/`, no `Domain`) prefixes, plus `SameSite=None` -> `Secure`.
- **`CookieJar` (`alloc`)**: Full client-side cookie store backed by unified `KeyValTable<V>` with CHIPS partition keys, SameSite request contexts, adaptive keyed indexing, and O(1) oldest-entry eviction.

### 6. `src/cors.rs` (1,595 lines) — Fetch / CORS Policy Engine & Headers
- **Types & Functions**: `Origin<'a>`, `AccessControlAllowOrigin<'a>`, `CorsMethod<'a>`, `CorsMethodMask`, `CorsMethods<'a>`, `KnownHeaderMask`, `CorsRequestHeaders<'a>`, `CorsHeaderList<'a>`, compiled CORS policy evaluator (`CorsPolicy`), `parse_origin`, `parse_allow_origin`, `parse_allow_credentials`, `encode_allow_credentials`, `parse_max_age`, `encode_max_age`, `parse_request_method`.

### 7. `src/csp.rs` (772 lines) — Content Security Policy (CSP3)
- **Types**: `CspError`, `CspDirective`, `CspKeyword`, `CspHashAlgorithm`, `CspSource<'a>`, `CspDirectiveEntry<'a>`, `CspPolicy<'a>`, `ContentSecurityPolicy`, `ContentSecurityPolicyReportOnly`, `CspBuilder`.
- **Constants**: `DEFAULT_STRICT_POLICY: &[u8]` (`csp.rs:762`).

### 8. `src/browser_sec.rs` (728 lines) — Fetch Metadata, Isolation & Helmet Defaults
- **Typed Enums**: `SecFetchSite`, `SecFetchMode`, `SecFetchDest`, `SecFetchUser`, `CrossOriginOpenerPolicy`, `CrossOriginEmbedderPolicy`, `CrossOriginResourcePolicy`, `XContentTypeOptions`, `XFrameOptions`, `ReferrerPolicy`, `OriginAgentCluster`, `XDnsPrefetchControl`, `XPermittedCrossDomainPolicies`.
- **`ClearSiteData`** (`browser_sec.rs:184`) & **`PermissionsPolicy<'a>`** (`browser_sec.rs:315`): Bitflag struct and stack-allocated `PermissionsPolicyBuilder<'a, const N: usize = 16>`.

### 9. `src/hsts.rs` (227 lines) — HTTP Strict Transport Security (RFC 6797)
- **Types & Functions**: `StrictTransportSecurity`, `parse_hsts`, `HstsError`. Rejects duplicate directives and invalid quoted values per RFC 6797 §6.1.

### 10. `src/redirect.rs` (335 lines) — Safe Redirect Classification & Header Sanitization
- **Types & Functions**: `RedirectError`, `RedirectRelation`, `RedirectMethodRewrite<'a>`, `UriOrigin<'a>`, `RedirectSanitizeConfig`, `parse_uri_origin`, `same_origin`, `is_scheme_downgrade`, `classify_redirect`, `rewrite_redirect_method`, `sanitize_redirect_headers`, `sanitize_redirect_headers_with_config`.

### 11. `src/http_sig.rs` (1,232 lines) — RFC 9421 HTTP Message Signatures
- **Types**: `HttpSigError`, `DerivedComponent`, `ComponentId<'a>`, `SignatureParams<'a>`, `SignatureInputEntry<'a>`, `ComponentIter<'a>`, plus single-pass `Signature-Input` / `Signature` header codecs and canonical §2.5 signature-base builder.

### 12. `src/sig_crypto.rs` (1,213 lines) — Pure-Rust Constant-Time SHA-256/512, HMAC-SHA256/512 & Ed25519
- **Purpose**: Zero-dependency, `#![forbid(unsafe_code)]`, `no_std` cryptographic primitives backing RFC 9421 signing/verification and `marbhttp-body::digest` SHA-256/512 delegation.
- **Functions & Hardening (PR `#956`)**: `ct_eq` (`sig_crypto.rs:26`), streaming `Sha256` / `Sha512`, `hmac_sha256` / `verify_hmac_sha256` / `hmac_sha512` / `verify_hmac_sha512`, Curve25519 field/point arithmetic, and hardened RFC 8032 Ed25519 (`ed25519_public_key`, `ed25519_sign`, `ed25519_verify` at `sig_crypto.rs:1190`).

### 13. `src/digest.rs` (418 lines) — RFC 9530 HTTP Digest Fields & `Unencoded-Digest`
- **Functions & Types**: `is_deprecated_algorithm` (`digest.rs:55`), `DigestError`, `DigestEntry<'a>`, `DigestPreference<'a>`, `DigestIter<'a>`, `WantDigestIter<'a>`, `ContentDigest`, `ReprDigest`, `WantContentDigest`, `WantReprDigest`, `UnencodedDigest` (`digest.rs:351`), and `WantUnencodedDigest` (`digest.rs:372`).

### 14. `src/forwarded.rs` (1,135 lines) — RFC 7239 `Forwarded`, `X-Forwarded-*`, `Via` & CIDR
- **Types & CIDR matching**: `NodeId<'a>`, `NodePort<'a>`, `Node<'a>`, `ForwardedElement<'a>`, `ForwardedIter<'a>`, `XForwardedForIter<'a>`, `ViaHop<'a>`, `ViaIter<'a>`, `Ipv4Cidr`, `Ipv6Cidr`, `IpCidr`, `parse_ipv4_addr`, `parse_ipv6_addr`.

### 15. `src/client_cert.rs` (251 lines) — RFC 9440 `Client-Cert` & `Client-Cert-Chain`
- **Types & Functions**: `ClientCertError`, `ClientCert<'a>`, `ClientCertChain<'a>`, `ClientCertChainIter<'a>`, `encode_client_cert`, `encode_client_cert_chain`.

### 16. `src/transcode.rs` (950 lines) — RFC 9110/9111 Proxy Transcoding Invariants & Negotiation
- **Types & Functions**: `TranscodeError`, `TranscodeMode`, `TranscodeEncoding`, `TranscodeGuardReason`, `TranscodePolicy`, `TranscodeRequest<'a>`, `TranscodeAction`, `TranscodeHeaderUpdates`, `TranscodePlan`, `has_no_transform`, `allows_transcode`, `weaken_etag`, `strip_range_for_transcode`, `apply_response_transcode`, `negotiate_transcoding`.

### 17. `src/trace_context.rs` (366 lines) — W3C Trace Context
- **Constants & Types**: `MAX_TRACESTATE_MEMBERS` (`32`), `TraceContextError`, `Traceparent`, `Tracestate<'a>`.

### 18. `src/baggage.rs` (366 lines) — W3C Baggage
- **Types & Functions**: `BaggageError`, `BaggageProperty<'a>`, `BaggagePropertyIter<'a>`, `BaggageMember<'a>`, `BaggageIter<'a>`, `Baggage<'a>`, `parse_baggage`, `find_baggage`, `encode_baggage`.

### 19. `src/server_timing.rs` (528 lines) — W3C `Server-Timing` & `Timing-Allow-Origin`
- **Types & Functions**: `ServerTimingError`, `ServerTimingMetric<'a>`, `ServerTiming<'a>`, `ServerTimingIter<'a>`, `parse_server_timing`, `encode_server_timing`, `TimingAllowOrigin<'a>`, `encode_timing_allow_origin`.

### 20. `src/cdn_cache.rs` (1,019 lines) — RFC 9213 `CDN-Cache-Control`, RFC 9211 `Cache-Status` & `No-Vary-Search`
- **Types**: `CdnCacheError`, `CdnCacheControl`, `CacheIdentifier<'a>`, `CacheStatusForward`, `CacheStatusEntry<'a>`, `NoVarySearchParams<'a>`, `NoVarySearchStringIter<'a>`, `NoVarySearch<'a>`.

### 21. `src/altsvc.rs` (1,034 lines) — RFC 7838 `Alt-Svc`
- **Types & Functions**: `AltSvcError`, `AltSvcEntry<'a>`, `AltSvcIter<'a>`, `AltSvc<'a>`, `encode_entries`, plus `alloc` `AltSvcCache`.

### 22. `src/link.rs` (430 lines) — RFC 8288 `Link`
- **Types & Functions**: `LinkParam<'a>`, `LinkParamsIter<'a>`, `LinkValue<'a>`, `LinkIter<'a>`, `Link<'a>`, `parse_link`, `parse_link_each`, `encode_link_value`.

### 23. `src/content_disposition.rs` (657 lines) — RFC 6266 / RFC 8187 `Content-Disposition`
- **Types & Functions**: `ExtValue<'a>`, `ContentDisposition<'a>`, `ContentDispositionBuilder`, `encode_ext_value`, `encode_utf8_ext_value`, `parse_content_disposition`.

### 24. `src/compression_dict.rs` (738 lines) — RFC 9842 Compression Dictionary Transport Headers
- **Constants & Types (hardened in PR `#956`)**: `MAX_DICTIONARY_ID_LEN` (`compression_dict.rs:32`), `UseAsDictionary<'a>` (`compression_dict.rs:81`), `AvailableDictionary<'a>` (`compression_dict.rs:195`), `DictionaryId<'a>` (`compression_dict.rs:243`), plus `DictionaryMatchPolicy` and URLPattern matching helpers. Pairs with `marbhttp-body/src/codec.rs` (`DcbEncoder`/`DcbDecoder`, `DczEncoder`/`DczDecoder`).

### 25. `src/early_data.rs` (298 lines) — RFC 8470 Using Early Data in HTTP (0-RTT Replay Policy)
- **Constants & Types**: `EARLY_DATA_HEADER_NAME`, `TOO_EARLY_STATUS` (`425`), `EarlyData`, `EarlyDataError`, `TooEarlyReason`, `EarlyDataDecision`, `EarlyDataRequest<'a>`, `EarlyDataPolicy`. Re-exported and integrated by `marbhttp-h2` and `marbhttp-h3`.

### 26. `src/pool.rs` (2,000 lines, `alloc`) — Sans-IO Per-Origin `ConnectionPool<T>` & Multiplexed ORIGIN Coalescing
- **Types**: `PoolKey`, `PoolKeyRef<'a>`, `ReuseOrder`, `PoolError`, `PoolConfig` (`max_coalesced_origins_per_conn` at `pool.rs:295`, `max_total_coalesced_origins` at `pool.rs:297`), `DialOutcome`, `DialFinishOutcome<T>`, `AcquireOutcome<T>`, `PoolStats`, `MuxConnId`, `MuxConnState`, `MuxAcquireOutcome`, `MuxReleaseOutcome<T>`, `MuxPoolStats`, `AltSvcPoolDecision`.
- **`ConnectionPool<T>`** (`pool.rs:634`): Generic sans-IO connection pool with bounded RFC 8336 / RFC 9412 `ORIGIN`-frame coalescing.

### 27. `src/priority.rs` (1,799 lines) — RFC 9218 `ExtensiblePriority` & RFC 9651 `sfv`
- **`pub mod sfv`**: Zero-copy Structured Field Values parser & encoder (`BareItem`, `Params`, `Item`, `InnerList`, `ListMember`, `ListIter`, `DictIter`, `parse_item`, Date & Display String RFC 9651 support hardened in PR `#956`).
- **`ExtensiblePriority`**: RFC 9218 urgency (`0..=7`, default `3`) and incremental (`bool`) parser/encoder.

### 28. `src/websocket.rs` (888 lines) — RFC 6455 WebSocket Upgrade & SHA-1
- **Types**: `UpgradeProtocol<'a>`, `Upgrade<'a>`, `SecWebSocketKey`, `SecWebSocketAccept` (built-in pure-Rust SHA-1), `SecWebSocketVersion`, `SecWebSocketProtocol<'a>`, `SecWebSocketExtensions<'a>`.

### 29. `src/webtransport.rs` (333 lines) — Shared WebTransport Handshake, Capsules & Origin Validation
- **Constants & Functions**: `PROTOCOL_WEBTRANSPORT` (`webtransport.rs:30`), 14 WebTransport capsule type constants, `encode_wt_available_protocols` (`webtransport.rs:111`), `parse_wt_available_protocols`, `negotiate_wt_protocol`, `webtransport_request_headers*`, `webtransport_response_headers*`, `origins_match_tuple` (`webtransport.rs:219`), `check_same_origin`, `OriginPolicy`, `validate_origin_policy`.

### 30. `src/origin.rs` (140 lines) — RFC 8336 / RFC 9412 `ORIGIN` Frame Payload
- **Types & Functions**: `OriginEncodeError`, `payload_len`, `write_payload_into_slice`, `encode_payload_into`. Shared by `marbhttp-h2` and `marbhttp-h3`.

### 31. `src/binary_http.rs` (2,155 lines, `#[doc(hidden)]`) — Shared H2/H3 Semantic Validator
- **Types & Functions**: `RequestMethod`, `BodyTracker`, `OutboundHeaderValidator`, `validate_request`, `validate_request_ex`, `validate_response`, `validate_response_ex`, `validate_trailers`, `validate_trailers_allowlist`, `is_valid_strict_header_name`, `is_valid_strict_header_value`, `is_sensitive_header`, `is_forbidden_header_name`.

### 32. `src/codec.rs` (1,016 lines) — Shared Wire Codecs (`prefixed_int`, `varint`, `capsule`)
- **Submodules**: `pub mod prefixed_int` (RFC 7541 / RFC 9204), `pub mod varint` (RFC 9000), `pub mod capsule` (RFC 9297 `RawCapsuleReader`), plus `IndexingMode`, `StageBufN<N>`, `OriginPayloadIter`, `fast_hash_slice`, `fast_hash_pair`.

### 33. `src/base64.rs` (445 lines, `#[doc(hidden)]`) — Constant-Time Base64 & Base64url
- **Standard Base64 (constant-time)**: `ct_val`, `ct_enc`, `decode_standard_ct`, `encode_standard`, `is_valid_standard`, `is_valid_csp_token`.
- **Base64url (no-pad)**: `encode_url_nopad_into`, `decode_url_nopad_into`, `*_into_sink`.

### 34. `src/huffman.rs` (1,009 lines, `#[doc(hidden)]`) — RFC 7541 Appendix B Huffman Codec
- **Tables & Functions**: `HUFFMAN_CODES`, `HUFFMAN_LENS`, `HUFFMAN_ENC`, compact multi-bit fast decode table (`TABLES: HuffmanTables`), `huffman_encoded_len`, `huffman_encode*`, `huffman_decode*`. Rejects non-all-1s EOS padding, padding > 7 bits, and explicit EOS symbol (`256`). Shared by `marbhttp-h2` and `marbhttp-h3`.
