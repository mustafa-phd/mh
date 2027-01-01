# `marbhttp-header-secure` (31 Security, Extension, Pool, Crypto, WebTransport & Codec Modules) — Technical Reference

Detailed reference for the **31 security, HTTP extension, connection-pool, cryptographic, WebTransport, and wire-codec modules** in `marbhttp-header-secure`. Every module is `#![forbid(unsafe_code)]`, zero-dependency, and `#![no_std]`-compatible (with optional `alloc` conveniences where noted). See [`ref/marbhttp-header-secure.md`](./marbhttp-header-secure.md) for the crate-wide overview and [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) for the 14 core modules.

---

## Part 1: Module Map & Grouping

| Category | Modules (31 total) | RFC / Standard |
|---|---|---|
| **Auth, Cookies & Browser Security** | `auth`, `cookie`, `cors`, `csp`, `browser_sec`, `hsts`, `redirect` | RFC 9110 §11, RFC 7617/6750/7616, RFC 6265bis, Fetch/CORS, CSP3, HSTS (RFC 6797) |
| **Integrity, Signatures, Crypto, Proxies & Transcode** | `http_sig`, `sig_crypto`, `digest`, `forwarded`, `client_cert`, `transcode` | RFC 9421, FIPS 180-4 / RFC 2104 / RFC 8032 (SHA-256/512, HMAC-SHA256/512, Ed25519), RFC 9530, RFC 7239, RFC 9440, RFC 9110 §8.8.3/§14 & RFC 9111 §5.2 |
| **Observability, Caching, Dicts, 0-RTT & Pool** | `trace_context`, `baggage`, `server_timing`, `cdn_cache`, `altsvc`, `link`, `content_disposition`, `compression_dict`, `early_data`, `pool` | W3C Trace Context / Baggage / Server Timing, RFC 9213/9211 + `No-Vary-Search`, RFC 7838, RFC 8288, RFC 6266/8187, RFC 9842, RFC 8470, RFC 8336/9412 ORIGIN coalescing |
| **Priorities, Upgrades, WebTransport & Origins** | `priority` (`sfv`), `websocket`, `webtransport`, `origin` | RFC 9218, RFC 8941/9651 (SFV), RFC 6455, draft-ietf-webtrans-http2 / http3, RFC 8336/9412 |
| **Shared Binary HTTP & Wire Codecs** | `binary_http`, `codec`, `base64`, `huffman` | RFC 9113/9114/9204/9297/7541 (shared by `marbhttp-h2` & `marbhttp-h3`) |

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/auth.rs` (945 lines) — HTTP Authentication (RFC 9110 §11, Basic/Bearer/Digest)
- **Types**: `AuthScheme<'a>`, `AuthParam<'a>`, `AuthParamIter<'a>`, `AuthPayload<'a>`, `Credentials<'a>`, `BasicCredentials<'a>`, `Challenge<'a>`, `ChallengeIter<'a>`, `ZeroizeBuf<const N: usize>`.
- **Functions**: `parse_authorization`, `decode_basic_into` (constant-time Base64 via `base64.rs`), `zeroize_bytes`, `parse_challenges`, `parse_auth_params_each`, `is_valid_token68`, `unescape_quoted`, `unescape_value`, `encode_basic`, `encode_bearer`, `encode_challenge`, `encode_challenge_token68`, `encode_challenge_params`.
- **Invariants**: Rejects control chars/CRLF injection in credentials and challenge parameters; scrubs Basic auth bridge scratch buffers via `ZeroizeBuf`/`zeroize_bytes` (PR `#779`); enforces strict `token68` / `auth-param` grammar.

### 2. `src/cookie.rs` (2,728 lines) — RFC 6265bis Cookies & `CookieJar`
- **Core (`no_std`) types**: `Cookie<'a>`, `Cookies<'a>`, `CookieIter<'a>`, `MultiCookieIter<'a, I>`, `SetCookie<'a>`, `HttpDate` (`DAYS_4`, `MONTHS_4` lookup tables).
- **Security validation**: `SetCookie::validate_security` enforces `__Secure-` (requires `Secure`) and `__Host-` (requires `Secure`, `Path=/`, no `Domain`) prefixes, plus `SameSite=None` -> `Secure` requirements.
- **Parsers & encoders**: `parse_cookies`, `parse_cookies_multi`, `find_cookie_multi`, `parse_set_cookie`, `parse_set_cookie_strict`, `SetCookie::removal`, `encode_cookies`.
- **`CookieJar` (`alloc`)**: Full client-side cookie store backed by unified `KeyValTable<V>` (PR `#786`) with compact flags (`CF_HOST_ONLY`, `CF_SECURE`, `CF_HTTP_ONLY`, `CF_PERSISTENT`, `CF_PARTITIONED`, `CF_HAS_EXPIRES`, `CF_ALIVE`), CHIPS partition keys (`PARTITION_NONE`), SameSite request contexts (`SAME_SITE`, `CROSS_SITE_SUBRESOURCE`, `CROSS_SITE_TOP_LEVEL_NAVIGATION`), adaptive keyed indexing (`KEY_INDEX_THRESHOLD`, `SECURE_INDEX_THRESHOLD`), and domain/path matching (`MATCH_SMALL_CAP`, `MATCH_STACK_CAP`).

### 3. `src/cors.rs` (1,579 lines) — Fetch / CORS Policy Engine & Headers
- **Types**: `Origin<'a>`, `AccessControlAllowOrigin<'a>`, `CorsMethod<'a>`, `CorsMethodMask` (`EMPTY`, `ALL_STANDARD`), `CorsMethods<'a>`, `KnownHeaderMask`, `CorsRequestHeaders<'a>`, `CorsHeaderList<'a>`, plus compiled CORS policy evaluator with fixed-size hash tables (`CORS_ORIGIN_TAB`, `CORS_ORIGIN_SMALL_TAB`, `CORS_HEADER_TAB`) and packed `Vary` builder (`VARY_PACKED`, `VARY_HASH_SEED`).
- **Functions**: `parse_origin`, `parse_allow_origin`, `parse_allow_credentials`, `encode_allow_credentials`, `parse_max_age`, `encode_max_age`, `parse_request_method`.
- **Invariants**: Never reflects `*` when `Access-Control-Allow-Credentials: true`; emits appropriate `Vary: Origin` / `Access-Control-Request-*` headers to prevent cache poisoning.

### 4. `src/csp.rs` (768 lines) — Content Security Policy (CSP3)
- **Types**: `CspError`, `CspDirective` (standard directive enum with `from_bytes`/`as_bytes`/`as_str`), `CspKeyword`, `CspHashAlgorithm` (`sha256`/`sha384`/`sha512`), `CspSource<'a>`, `CspDirectiveEntry<'a>`, `CspPolicy<'a>`, `ContentSecurityPolicy`, `ContentSecurityPolicyReportOnly`.
- **Constants**: `DEFAULT_STRICT_POLICY: &[u8]` (`csp.rs:848`).
- **Invariants**: Validates nonce/hash base64 tokens via `base64::is_valid_csp_token`; rejects CRLF and invalid source expressions.

### 5. `src/browser_sec.rs` (678 lines) — Fetch Metadata, Isolation & Helmet Defaults
- **Typed Enums**: `SecFetchSite`, `SecFetchMode`, `SecFetchDest` (O(1) dispatch, PR `#807`), `SecFetchUser`, `CrossOriginOpenerPolicy`, `CrossOriginEmbedderPolicy`, `CrossOriginResourcePolicy`, `XContentTypeOptions`, `XFrameOptions`, `ReferrerPolicy`, `OriginAgentCluster`, `XDnsPrefetchControl`, `XPermittedCrossDomainPolicies`.
- **`ClearSiteData`** (`browser_sec.rs:160`): Bitflag struct (`EMPTY`, `CACHE`, `COOKIES`, `STORAGE`, `EXECUTION_CONTEXTS`, `CLIENT_HINTS`, `ALL`) with packed `DIRECTIVE_BYTES`/`DIRECTIVE_SPANS`.
- **`PermissionsPolicy<'a>`** (`browser_sec.rs:305`): Parser, `PermissionsAllowlist<'a>`, and stack-allocated `PermissionsPolicyBuilder<'a, const N: usize = 16>`.

### 6. `src/hsts.rs` (227 lines) — HTTP Strict Transport Security (RFC 6797)
- **Types & Functions**: `StrictTransportSecurity` (`new`, `with_include_sub_domains`, `with_preload`, `parse`, `format_into`, `encode`), `parse_hsts`, `HstsError`.
- **Invariants**: Rejects duplicate `max-age` / `includeSubDomains` / `preload` directives and invalid quoted values per RFC 6797 §6.1.

### 7. `src/redirect.rs` (330 lines) — Safe Redirect Classification & Header Sanitization
- **Types**: `RedirectError`, `RedirectRelation` (`.strips_credentials()`), `RedirectMethodRewrite<'a>`, `UriOrigin<'a>`, `RedirectSanitizeConfig` (`DEFAULT`, `with_strip_referer_on_downgrade`, `with_strip_sensitive_entries`).
- **Functions**: `parse_uri_origin`, `same_origin`, `is_scheme_downgrade`, `classify_redirect`, `rewrite_redirect_method` (RFC 9110 §15.4 301/302/303/307/308), `is_redirect_body_header`, `strip_redirect_body_headers`, `format_host_for_uri`, `update_redirect_host_header`, `is_sensitive_redirect_header`, `sanitize_redirect_headers`, `sanitize_redirect_headers_with_config`.
- **Invariants**: Strips `Authorization`, `Proxy-Authorization`, `Cookie`, and sensitive entries on cross-origin redirects or HTTPS->HTTP downgrades; strips `Referer` on scheme downgrade.

### 8. `src/http_sig.rs` (1,214 lines) — RFC 9421 HTTP Message Signatures
- **Constants**: `MAX_COVERED_COMPONENTS`, `SFV_INT_MAX`, `SFV_INT_MIN`.
- **Types**: `HttpSigError`, `DerivedComponent` (`@method`, `@target-uri`, `@authority`, `@scheme`, `@request-target`, `@path`, `@query`, `@query-param`, `@status`), `ComponentId<'a>` (`field`, `derived`, `query_param`, modifiers `with_sf`, `with_key`, `with_bs`, `with_req`, `with_tr`), `SignatureParams<'a>` (`created`, `expires`, `nonce`, `alg`, `keyid`, `tag`), `SignatureInputEntry<'a>`, `ComponentIter<'a>`, plus single-pass `Signature-Input` / `Signature` header codecs and canonical §2.5 signature-base builder.

### 9. `src/sig_crypto.rs` (961 lines) — Pure-Rust Constant-Time SHA-256/512, HMAC-SHA256/512 & Ed25519
- **Purpose**: Zero-dependency, `#![forbid(unsafe_code)]`, `no_std` cryptographic primitives backing RFC 9421 signing/verification and `marbhttp-body::digest` SHA-256/512 delegation without external crates.
- **Functions & Constants**:
  - `ct_eq(a: &[u8], b: &[u8]) -> bool`: Constant-time byte-slice equality.
  - Pure-Rust streaming `Sha256` / `Sha512` + `hmac_sha256` / `verify_hmac_sha256` / `hmac_sha512` / `verify_hmac_sha512`.
  - Curve25519 field/point arithmetic (`MASK51`, `FOUR_P0`, `FOUR_PN`, `D`, `D2`, `SQRT_M1`, `IDENTITY`, `BASE`) and RFC 8032 Ed25519: `ed25519_public_key`, `ed25519_sign`, `ed25519_verify`.

### 10. `src/digest.rs` (418 lines) — RFC 9530 HTTP Digest Fields & `Unencoded-Digest`
- **Types**: `DigestError`, `DigestEntry<'a>`, `DigestPreference<'a>`, `DigestIter<'a>`, `WantDigestIter<'a>`, typed headers `ContentDigest`, `ReprDigest`, `WantContentDigest`, `WantReprDigest`, plus `UnencodedDigest` (`digest.rs:387`) and `WantUnencodedDigest` (`digest.rs:411`).
- **Functions**: `is_deprecated_algorithm` (`digest.rs:59`), `encode_digests`, `encode_want_digests`. Consumed by `marbhttp-body-secure::digest::DigestVerifier`.

### 11. `src/forwarded.rs` (1,125 lines) — RFC 7239 `Forwarded`, `X-Forwarded-*`, `Via` & CIDR
- **Constants**: `MAX_FORWARDED_EXTENSIONS`.
- **Types**: `NodeId<'a>`, `NodePort<'a>`, `Node<'a>`, `ForwardedElement<'a>`, `ForwardedIter<'a>`, `XForwardedForIter<'a>`, `ViaHop<'a>`, `ViaIter<'a>`.
- **CIDR matching**: `Ipv4Cidr`, `Ipv6Cidr`, `IpCidr` (`parse`, `contains`, `contains_bytes`), `parse_ipv4_addr`, `parse_ipv6_addr` — used for trusted-proxy chain stripping (right-to-left) to prevent client IP spoofing.

### 12. `src/client_cert.rs` (251 lines) — RFC 9440 `Client-Cert` & `Client-Cert-Chain`
- **Types**: `ClientCertError`, `ClientCert<'a>` (SFV Byte Sequence `Client-Cert` header wrapper with `parse`, `decode_der`, `encode`), `ClientCertChain<'a>` (SFV List `Client-Cert-Chain` wrapper), `ClientCertChainIter<'a>` (zero-copy iterator over DER-encoded certificate byte sequences).
- **Functions**: `encode_client_cert`, `encode_client_cert_chain` (single-pass SFV byte-sequence encoding via `ByteSink`).
- **Invariants**: Rejects non-byte-sequence SFV items, malformed Base64, and trailing garbage per RFC 9440 §2.

### 13. `src/transcode.rs` (1,077 lines) — RFC 9110/9111 Proxy Transcoding Invariants & Negotiation
- **Types**: `TranscodeError`, `TranscodeMode` (`Lossless`, `Lossy`), `TranscodeEncoding`, `TranscodeGuardReason`, `TranscodePolicy`, `TranscodeRequest<'a>`, `TranscodeAction`, `TranscodeHeaderUpdates`, `TranscodePlan`, `AcceptEncoding`.
- **Functions**:
  - `has_no_transform` & `allows_transcode`: Inspects `Cache-Control` for `no-transform` per RFC 9111 §5.2.1.6 / §5.2.2.6.
  - `is_weak_etag`, `is_valid_etag`, `weaken_etag`, `weaken_etag_header`: Weakens strong ETags (`"abc"` -> `W/"abc"`) per RFC 9110 §8.8.3 when a proxy applies content transformation.
  - `strip_range_for_transcode` & `apply_response_transcode`: Strips `Range` / `Content-Length` and weakens `ETag` atomically on `HeaderMap` (`alloc`) when transcoding responses.
  - `parse_qvalue`, `is_compressible_content_type`, `negotiate_transcoding`, `negotiate_transcoding_headers`: Full `Accept-Encoding` & content-type transcoding planner.

### 14. `src/trace_context.rs` (384 lines) — W3C Trace Context
- **Constants**: `MAX_TRACESTATE_MEMBERS` (`32`).
- **Types**: `TraceContextError`, `Traceparent` (16-byte `trace_id`, 8-byte `parent_id`, `trace_flags`, rejects all-zero IDs and version `0xff`), `Tracestate<'a>` (multi-header `append_header`, dedup via `SEEN_EMPTY`, `get`, `encode`).

### 15. `src/baggage.rs` (409 lines) — W3C Baggage
- **Types & Functions**: `BaggageError`, `BaggageProperty<'a>`, `BaggagePropertyIter<'a>`, `BaggageMember<'a>`, `BaggageIter<'a>`, `Baggage<'a>`, `is_baggage_octet`, `is_valid_baggage_value`, `parse_baggage`, `find_baggage`, `encode_baggage`, `encode_baggage_member_with_properties`.

### 16. `src/server_timing.rs` (462 lines) — W3C `Server-Timing` & `Timing-Allow-Origin`
- **Types & Functions**: `ServerTimingError`, `ServerTimingMetric<'a>` (`with_dur`, `with_desc`, `dur_micros`), `ServerTiming<'a>`, `ServerTimingIter<'a>`, `is_valid_duration`, `parse_duration_micros`, `parse_server_timing`, `encode_server_timing`, `TimingAllowOrigin<'a>` (`allows`, `encode_timing_allow_origin`).

### 17. `src/cdn_cache.rs` (886 lines) — RFC 9213 `CDN-Cache-Control`, RFC 9211 `Cache-Status` & `No-Vary-Search`
- **Types**: `CdnCacheError`, `CdnCacheControl` (SFV dictionary builder/parser), `CacheIdentifier<'a>`, `CacheStatusForward`, `CacheStatusEntry<'a>` (`hit`, `fwd`, `fwd_status`, `ttl`, `stored`, `collapsed`, `key`).
- **`No-Vary-Search` Support**: `NoVarySearchParams<'a>`, `NoVarySearchStringIter<'a>`, and `NoVarySearch<'a>` parse and encode SFV `No-Vary-Search` cache-key normalization rules (`key-order`, `params`, `except`).

### 18. `src/altsvc.rs` (947 lines) — RFC 7838 `Alt-Svc`
- **Types & Functions**: `AltSvcError`, `AltSvcEntry<'a>` (`new`, `with_max_age`, `with_persist`, `encode`), `AltSvcIter<'a>`, `AltSvc<'a>` (`clear`, `parse`, `is_clear`, `iter`, `encode`), `encode_entries`, plus `alloc` `AltSvcCache` / origin alternative-service tracking.

### 19. `src/link.rs` (430 lines) — RFC 8288 `Link`
- **Types & Functions**: `LinkParam<'a>`, `LinkParamsIter<'a>`, `LinkValue<'a>` (`rel`, `has_rel`, `title`, `media_type`, `hreflang`), `LinkIter<'a>`, `Link<'a>` (`find_rel`), `parse_link`, `parse_link_each`, `encode_link_value`.

### 20. `src/content_disposition.rs` (512 lines) — RFC 6266 / RFC 8187 `Content-Disposition`
- **Types & Functions**: `ExtValue<'a>` (`_parse_ext_value`, `decode`), `ContentDisposition<'a>` (`inline`, `attachment`, `form_data`, `with_name`, `with_filename`, `with_filename_ext`, `unescape_name`, `unescape_filename`, `encode`, `encode_with_filename_utf8`), single-pass encoders, `encode_ext_value`, `encode_utf8_ext_value`, `parse_content_disposition`, `ATTR_CHAR_MASK`.

### 21. `src/compression_dict.rs` (275 lines) — RFC 9842 Compression Dictionary Transport Headers
- **Constants**: `MAX_DICTIONARY_ID_LEN = 1024`.
- **Types & Typed Headers**:
  - `CompressionDictError`, `MatchDestIter<'a>`.
  - `UseAsDictionary<'a>`: `Use-As-Dictionary` SFV dictionary parser/encoder (`new`, `with_id`, `with_type`, `match_dest_iter`, `parse`, `encode`).
  - `AvailableDictionary<'a>`: `Available-Dictionary` SHA-256 byte-sequence parser/encoder (`parse`, `decode_hash -> Result<[u8; 32], _>`, `encode_hash`, `encode`).
  - `DictionaryId<'a>`: `Dictionary-ID` SFV string parser/encoder (`new`, `parse`, `encode`).
- **Pairs with**: `marbhttp-body/src/codec.rs` (`DcbEncoder`/`DcbDecoder`, `DczEncoder`/`DczDecoder`).

### 22. `src/early_data.rs` (297 lines) — RFC 8470 Using Early Data in HTTP (0-RTT Replay Policy)
- **Constants**: `EARLY_DATA_HEADER_NAME = b"early-data"`, `TOO_EARLY_STATUS = 425`, `TOO_EARLY_H2_H3_HEADERS`, `TOO_EARLY_HTTP1_RESPONSE`.
- **Types & Policy**:
  - `EarlyData` (`TypedHeader`, `VALUE = b"1"`), `EarlyDataError`, `TooEarlyReason`, `EarlyDataDecision` (`is_allowed`, `is_rejected`, `status_code`, `should_add_early_data_header`).
  - `EarlyDataRequest<'a>`, `EarlyDataPolicy` (`new`, `strict`, `reject_all`, `with_allow_safe_methods`, `with_allow_idempotent_methods`, `with_allow_query_string`, `with_allow_authenticated`, `evaluate`, `evaluate_method`).
  - Helpers: `has_early_data_header`, `is_safe_method`, `is_idempotent_method`, `can_retry_after_425`, `encode_too_early_http1`, `too_early_response_head`. Re-exported and integrated by both `marbhttp-h2` and `marbhttp-h3`.

### 23. `src/pool.rs` (1,675 lines, `alloc`) — Sans-IO Per-Origin `ConnectionPool<T>` & Multiplexed ORIGIN Coalescing
- **Types**: `PoolKey`, `PoolKeyRef<'a>`, `ReuseOrder` (LIFO/FIFO), `PoolError`, `PoolConfig` (`with_max_idle_per_origin`, `with_max_active_per_origin`, `with_max_total_idle`, `with_idle_timeout_secs`, `with_reuse_order`, `with_max_coalesced_origins_per_conn` default `64`, `with_max_total_coalesced_origins` default `1024`), `DialOutcome`, `DialFinishOutcome<T>`, `AcquireOutcome<T>`, `PoolStats`, `MuxConnId`, `MuxConnState`, `MuxAcquireOutcome`, `MuxReleaseOutcome<T>`, `MuxPoolStats`, `AltSvcPoolDecision`.
- **`ConnectionPool<T>`** (`pool.rs:654`): Generic sans-IO connection pool (`new`, `config`, `stats`, `origin_counts`, `is_drained`, `begin_dial`, `acquire`, `release`, `discard`, `evict_expired`, `clear_origin`, `start_drain`) plus multiplexed H2/H3 connection pooling with bounded RFC 8336 / RFC 9412 `ORIGIN`-frame coalescing (PR `#910`).

### 24. `src/priority.rs` (1,497 lines) — RFC 9218 `ExtensiblePriority` & RFC 8941/9651 `sfv`
- **`pub mod sfv`**: Zero-copy Structured Field Values parser & encoder (`BareItem`, `Params`, `ParamsIter`, `Item`, `InnerList`, `InnerListIter`, `ListMember`, `ListIter`, `DictIter`, `parse_item`, `write_dedup_iter`, `MAX_INT = 999_999_999_999_999`). Reused by `cdn_cache`, `client_cert`, `digest`, `http_sig`, `compression_dict`, `browser_sec`, `marbhttp-h2`, and `marbhttp-h3`.
- **`ExtensiblePriority`**: RFC 9218 urgency (`0..=7`, default `3`) and incremental (`bool`) parser/encoder (`DEFAULT`).

### 25. `src/websocket.rs` (831 lines) — RFC 6455 WebSocket Upgrade & SHA-1
- **Types**: `UpgradeProtocol<'a>`, `Upgrade<'a>` (`websocket`, `contains_websocket`), `SecWebSocketKey` (`from_nonce`), `SecWebSocketAccept` (`from_key` using built-in pure-Rust SHA-1 with `WS_GUID`, `WS_GUID_WORDS`, `WS_ACCEPT_W1_K`, `K0..K3`), `SecWebSocketVersion` (`V13`), `SecWebSocketProtocol<'a>` (`negotiate` with O(1) subprotocol lookup).

### 26. `src/webtransport.rs` (306 lines at `HEAD`; 317 lines with doctests) — Shared WebTransport Handshake, Capsules & Origin Validation
- **Constants** (`webtransport.rs:30–68`): `PROTOCOL_WEBTRANSPORT`, `WT_AVAILABLE_PROTOCOLS_HEADER`, `WT_PROTOCOL_HEADER`, `ORIGIN_HEADER`, `WT_CLOSE_MESSAGE_MAX_LEN` (`1,024`), `WT_MAX_STREAMS_LIMIT` (`1 << 60`), and all 14 WebTransport capsule type constants (`CAPSULE_TYPE_WT_RESET_STREAM` through `CAPSULE_TYPE_WT_DRAIN_SESSION`).
- **Functions & Types**: `encode_wt_available_protocols`, `encode_wt_protocol`, `for_each_wt_protocol_raw`, `parse_wt_available_protocols`, `decode_wt_protocol`, `negotiate_wt_protocol`, `webtransport_request_headers*`, `webtransport_response_headers*`, `origins_match_tuple`, `check_same_origin`, `OriginPolicy`, `WebTransportRequest`, `validate_origin_same_origin`, `validate_origin_allowlist`, `validate_origin_policy`.
- **Consumers**: Re-used directly by both `marbhttp-h2/src/webtransport.rs` and `marbhttp-h3/src/webtransport.rs`.

### 27. `src/origin.rs` (125 lines) — RFC 8336 / RFC 9412 `ORIGIN` Frame Payload
- **Types & Functions**: `OriginEncodeError`, `payload_len`, `write_payload_into_slice`, `encode_payload_into` (single-pass encoder). Shared by `marbhttp-h2` and `marbhttp-h3` `ORIGIN` frames.

### 28. `src/binary_http.rs` (2,114 lines, `#[doc(hidden)]`) — Shared H2/H3 Semantic Validator
- **Purpose**: Single source of truth for HTTP/2 (RFC 9113) and HTTP/3 (RFC 9114) pseudo-header, regular header, trailer, and outbound header validation.
- **Types & Constants**: `RequestMethod`, `BodyTracker` (`UNBOUNDED`), `OutboundHeaderValidator`, `OutboundStepInfo`, `OutboundCacheMeta`, static-mask flags (`SM_REG`, `SM_PCHAR`, `SM_KIND_*`), `TRAILER_ALLOW_STACK_CAP`.
- **Functions**: `validate_request`, `validate_request_ex`, `validate_response`, `validate_response_ex`, `validate_trailers`, `validate_trailers_allowlist`, `validate_trailers_allowlist_compiled`, `is_valid_strict_header_name`, `is_valid_strict_header_value`, `is_sensitive_header`, `is_forbidden_header_name`, `verify_http1_request_head`.

### 29. `src/codec.rs` (1,017 lines) — Shared Wire Codecs (`prefixed_int`, `varint`, `capsule`)
- **`pub mod prefixed_int`**: RFC 7541 §5.1 / RFC 9204 N-bit prefix integer codec (`decode`, `encode`, `encode_into`, `encoded_len`).
- **`pub mod varint`**: RFC 9000 §16 QUIC 62-bit variable-length integer codec (reused by `marbhttp-h3` and `capsule`).
- **`pub mod capsule`**: RFC 9297 Capsule Protocol `RawCapsuleReader` & encoder (wrapped via `define_capsule_reader!` in `marbhttp-h2` and `marbhttp-h3`).
- **Helpers**: `IndexingMode` (`Indexed`, `NeverIndexed`, `Literal`), `StageBufN<N>` (backed by `sink::StackSpillBuf<N>`) / `StageBuf`, `encode_string_prefixed`, `decode_string_prefixed`, `OriginPayloadIter`, `fast_hash_slice`, `fast_hash_pair`, `eq_bytes_eqlen`.

### 30. `src/base64.rs` (433 lines at `HEAD`; 445 lines with doctests, `#[doc(hidden)]`) — Constant-Time Base64 & Base64url
- **Standard Base64 (constant-time)**: `ct_val`, `ct_enc`, `decode_standard_ct`, `encode_standard`, `encode_slice`, `decode_16`, `encode_12`, `is_valid_standard`, `is_valid_standard_fixed`, `is_valid_csp_token`.
- **Base64url (no-pad)**: `B64URL_ENC`, `B64URL_DEC`, `url_nopad_encoded_len`, `url_nopad_decoded_len`, `encode_url_nopad_into`, `decode_url_nopad_into`, `*_into_sink` (used by `h2c` `HTTP2-Settings` and SFV/signatures).

### 31. `src/huffman.rs` (1,002 lines, `#[doc(hidden)]`) — RFC 7541 Appendix B Huffman Codec
- **Tables**: `HUFFMAN_CODES: [u32; 257]`, `HUFFMAN_LENS: [u8; 257]`, `HUFFMAN_ENC: [u64; 256]`, compact multi-bit fast decode table (`TABLES: HuffmanTables`, `FAST_BITS`, `FAST_SIZE`, `SLOW_MIN_BITS`, `CC_TO_FLAGS`).
- **Functions**: `huffman_encoded_len`, `huffman_encode`, `huffman_encode_into`, `huffman_encode_into_slice`, `huffman_encode_shorter`, `huffman_decode`, `huffman_decode_into`, `huffman_decode_into_slice`, `huffman_decode_into_slice_checked`, `huffman_decode_with_flags`.
- **Invariants**: Rejects non-all-1s EOS padding, padding > 7 bits, and explicit EOS symbol (`256`) per RFC 7541 §5.2 (`DECODE_ERR_INVALID`, `DECODE_ERR_TOO_LARGE`). Shared by `marbhttp-h2` (HPACK) and `marbhttp-h3` (QPACK).
