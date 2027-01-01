# marbhttp-header

A SIMD-accelerated Rust HTTP/1.x head parser, RFC 9111 HTTP cache policy
engine, and typed header codec suite. Zero external runtime dependencies
(depends only on `marbhttp-header-secure`), MSRV 1.89, and `#![no_std]`
compatible (alloc-free core with `--no-default-features`; Cargo features:
`default = ["std"]`, `alloc`, `std`, `simd-tier-override`).

## Quickstart

```rust
use marbhttp_header::span::{parse_request_secure_default, Request, SecureStatus};

let wire = b"POST /v1/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello";
let mut req = Request::default();
let SecureStatus::Complete(outcome) = parse_request_secure_default(wire, &mut req).unwrap() else {
    unreachable!();
};
assert_eq!(req.method_slice(wire), b"POST");
assert_eq!(req.path_slice(wire), b"/v1/items");
assert_eq!(outcome.content_length, Some(5));
assert!(outcome.should_keep_alive());
assert_eq!(&wire[outcome.consumed..], b"hello");
```

## Scope: HEAD parser only, by design

`parse_request` / `parse_request_secure` and `parse_response` /
`parse_response_secure` return the consumed HEAD length only. Body bytes
after the consumed head are untouched by the parser: it does not read,
decode, or validate them. Secure returns `content_length` / `is_chunked`
metadata so the caller can frame the body, but framing the body is the
caller's job, done by the companion crates below. The ONLY exception is
the strict API's `parse_chunk_size`: it parses ONE chunk-size line (up
to 16 hex digits, RFC 9112 §7.1.1 chunk-extension grammar validated,
no trailing whitespace before CRLF, no trailer handling).

## Companion crates (workspace `marbhttp`)

- `marbhttp-header-secure`: standalone secure HEAD library (zero
  dependencies). The secure implementation lives ONLY there;
  `marbhttp_header::span` re-exports its API (`parse_request_secure`,
  `parse_response_secure`, `SecureConfig`, `SecureOutcome`,
  `SecureResponseOutcome`, `SecureError`, `SecureStatus`,
  `SecureResponseStatus`) so existing callers do not break. The
  secure error's `Parse` variant holds
  `marbhttp_header_secure::ParseError`.
- `marbhttp-body`: standalone body decoder & encoder (Normal analogue,
  depending only on `marbhttp-header-secure`): CL slices + chunked pull/lazy
  decoder, zero-copy, takes `marbhttp_header_secure::Header` spans + the
  original buffer (or generic header pairs), never re-parses headers.
- `marbhttp-body-secure`: secure HTTP/1.1 body decoder and encoder
  (`#![forbid(unsafe_code)]`, `no_std` alloc-free core, zero external
  runtime dependencies; depends only on `marbhttp-body` and
  `marbhttp-header-secure`): CL + chunked + trailer validation
  from a `SecureOutcome` (requests, via `framing_from_secure_outcome`)
  or `SecureResponseOutcome` (responses, via
  `framing_from_secure_response_outcome`), with trailers carrying
  Content-Length / Transfer-Encoding / Host rejected, plus compact
  outbound encoders, hardened multipart/form/SSE codecs, and `Body` trait
  re-exports.
- `marbhttp-h2`: zero external runtime dependencies (depends only on
  `marbhttp-header-secure`), `no_std` (+ `alloc`), `#![forbid(unsafe_code)]`
  HTTP/2 (RFC 9113), HPACK (RFC 7541), RFC 9218 `PriorityScheduler`,
  client/server roles, `1xx` informational responses, Extended CONNECT
  (RFC 8441), and `h2c` upgrade codec.
- `marbhttp-h3`: zero external runtime dependencies by default (depends
  only on `marbhttp-header-secure`; optional `quinn-proto`, `quinn-proto-ring`,
  `quinn`, and `tokio-quiche` features for `QuinnProtoTransport`, async
  `QuinnH3Connection`, and `TokioQuicheTransport`), `no_std` (+ `alloc`), `#![forbid(unsafe_code)]`
  HTTP/3 (RFC 9114), QPACK (RFC 9204), Server Push, WebTransport /
  Capsules, client/server roles, `1xx` informational responses, Extended
  CONNECT (RFC 9220), QUIC packet/lifecycle (RFC 9000/9001), and
  `H3TransportDriver`.

Two APIs live in this crate, and they are NOT the same parser:

1. Strict API: `marbhttp_header::Request`, `marbhttp_header::Response` (including `parse_with_uninit_headers` on both), `marbhttp_header::Header`,
   `marbhttp_header::ParserConfig` (both `&mut self` setters and `const fn with_*` builders plus getters), `marbhttp_header::parse_headers`, `marbhttp_header::parse_chunk_size`.
   Stable types, `#[non_exhaustive]` errors, and Partial semantics. Use it as `use marbhttp_header::{Request, EMPTY_HEADER, Status};`.

2. Span API: `marbhttp_header::span::parse_request(buf, &mut Request)` and
   `marbhttp_header::span::parse_response(buf, &mut Response)` (plus
   `parse_request_secure` / `parse_response_secure` for untrusted input, and
   pipelined batch helpers `parse_requests_batch` / `parse_responses_batch`).
   This is the Normal/Secure full-parse API (see Modes below).
   It returns offsets,
   not &str/&[u8] pairs: `Span { off: u32, len: u32 }`, 8 bytes per span,
   16 bytes per header, instead of 32 bytes per strict `Header`. Slices are
   obtained with `req.method_slice(buf)`, `req.path_slice(buf)`,
   `req.header_slice(buf, i)`, `req.get_all(buf, name)` / `req.headers_all(buf, name)`
   (case-insensitive multi-value header lookup via `HeaderValuesIter`), and
   `resp.reason_slice(buf)`, `resp.header_slice(buf, i)`, `resp.get_all(buf, name)`
   (for `ResponseN<N>`).

## Difference: strict vs span, in one table

|  | Strict (`marbhttp_header::Request`) | Span (`marbhttp_header::span`) |
|---|---|---|
| Output | `method: &str, path: &str, headers: &[Header{name:&str,value:&[u8]}]` | `method: Span, path: Span, headers: [Header;N], count (N=48 for Request)` |
| Header store | 32 bytes per header | 16 bytes per header |
| Method | any token method | any token method (tchar, one space); the known-method whitelist lives in Secure only |
| Path | URI_MAP 0x21-0x7E + 0x80-0xFF, UTF-8 checked | bytes 33..=126, space is delimiter, ASCII-only (RFC 9112 §3.2 / RFC 3986 pchar) |
| Header name | token table (A-Z a-z 0-9 + !#$%&'*+-.^_`|~) | token table, same as strict (tchar only) |
| Header value | TAB + 0x20-0x7E + 0x80-0xFF, trailing SP/HTAB trimmed | bytes >31 or TAB, !=127, leading OWS skipped, trailing OWS trimmed |
| Version | HTTP/1.0 / HTTP/1.1 as u64, with Partial prefix rules | same u64, complete only |
| Config | full ParserConfig (spaces after name, folding, ignore-invalid, etc., scalar slow path) | opt-in `SpanConfig` (`_with_config` / `_resume_with_config` / `diagnose_*_with_config`, all 7 `ParserConfig` toggles + `allow_relaxed_header_values`, default strict SIMD fast path) + fail-closed `SecureConfig` response leniency flags |

Use strict when you need the strict request/response types and Partial semantics. Use span Normal for syntax-only full parsing, span Secure for untrusted input, lazy-Normal only for head + on-demand headers. Do not use a lazy number as a full-parse number.

## Modes: exactly three (official definition)

A number without a mode label is mislabelled. Full detail is in SECURITY.md.
Lazy (`lazy::parse_head` + `get_header`, head-only, partial),
Normal (`span::parse_request`, eager full syntax),
Secure (`span::parse_request_secure`, eager full + framing).
Secure is the only secure request entry; there is no lazy
secure mode.

- **A lazy head number is not a full-parse number.** Do not quote
  a lazy head figure as a full-parse number, in either direction.
- **NORMAL = `span::parse_request`, syntax-only full parse.**
  All headers into spans. Checklist (each tested): any
  token method; path 33..=126, ASCII-only;
  name tchar only, never empty; value TAB or >31,
  !=127; obs-fold rejected; AVX == scalar verdicts including
  truncation (bad byte before colon/line-end is `Invalid` even
  on truncation; only clean truncation is `Incomplete`);
  count == 0 on error; head >1 MiB rejected (buffer may be
  larger); 49th header is
  `TooManyHeaders` in syntax. Normal does NOT do framing
  (duplicates, CL/TE, Host, target, known-method whitelist,
  strict CRLF) — that is Secure only, or Normal would cost
  what Secure costs.
- **SECURE = `span::parse_request_secure` / `span::parse_response_secure`, framing on Normal.**
  Known methods only (requests; unknown method is `UnknownMethod`),
  duplicates, CL+TE, malformed CL/TE, TE chunked-only, TE in
  HTTP/1.0 rejected, CL/TE for 1xx/204/CONNECT and TE for 304 rejected with
  `UnexpectedBody` (`304 Not Modified` allows `Content-Length` as RFC 9110 §15.4.5
  representation metadata while framing as `NoBody`), Host RFC 3986 with real IPv6 validation, Host
  required for HTTP/1.1 requests only, absolute/CONNECT authority ==
  Host (absolute-form with the scheme default port stripped; CONNECT
  literal), target forms, tchar-minus-underscore, strict CRLF, leading
  empty lines capped at 0 by default, header cap (`Request` /
  `Response`, 48 by default; `RequestN<N>` / `ResponseN<N>` for other
  capacities) mapped to `TooLarge`. Secure is slower because it adds
  framing validation to the parse. Framing always runs in a single
  fused pass. For standalone validation of already-parsed response
  headers, `validate_response_headers` (untrusted spans) and
  `validate_preparsed_response_headers` (spans freshly produced by
  `parse_response`) are also available.
  Never use raw `get_header` for security decisions:
  it returns the first occurrence and mixes absent with
  malformed, so a second Content-Length would be missed.
- **LAZY = `lazy::parse_head` + `get_header`, partial only.**
  Head + one header on demand. Never a full-parse number
  without the "head-only" label. `get_header_checked` is
  the only lazy call whose `None` means genuinely absent.

## How the span API gets its speed

- One 64-byte AVX512 block load per block, not one load per header segment.
  Colon, CR and LF masks are computed once per block and reused for every
  header inside that block.
- Delimiter-only: find ':' and CRLF with AVX512BW mask compares.
  Header names are checked with a nibble-shuffle tchar mask (two
  16-byte tables), not a scalar table scan. Bad-byte masks ride in
  the same loads. Path
  bytes are range-checked once during path scanning,
  trailing OWS is trimmed.
- SWAR path finding: space in 8-byte chunks with one u64 load per 8 bytes,
  instead of one load per byte (shared across SIMD, lazy, and scalar
  paths so verdicts cannot drift).
- Blank-line check as one `<32` compare instead of two compares for '\r'/'\n'.
- All leading OWS skipped after ':', trailing OWS trimmed (both in the
  same scans, not in a second pass).
- AVX512 detection cached in a static AtomicU8, not checked per parse.
  Runtime dispatch, one public entry (`span::parse_request`):
  x86_64 AVX512 (64-byte blocks) -> AVX2 (32-byte) -> SSE4.2 (16-byte)
  -> SWAR (8-byte u64 chunks, 16-byte u128 chunks for long values);
  x86 32-bit AVX2 -> SSE4.2 -> SWAR; (std builds; no_std i686 falls straight to SWAR, see matrix) aarch64 NEON (16-byte any-check +
  the same SWAR exact-position scans, so NEON cannot change a verdict)
  -> SWAR. AVX (float-only, no integer byte compares) is deliberately
  NOT a tier: an AVX-only CPU uses SSE4.2, which is strictly more capable
  here. SVE/SVE2 is NOT implemented on stable Rust (its intrinsics are
  nightly-only), so an SVE2 CPU falls back to NEON, then SWAR -- correct,
  never an untested path. The SIMD-disabled fallback is SWAR, never
  a per-byte loop; SWAR needs no CPU feature detection and no
  intrinsics, so it is the portable guarantee on
  all devices.
  Verdict parity across every tier is tested, not assumed: the same
  corpus (chunk boundaries, bad bytes at every offset, truncations,
  header cap) must give the same accept/reject on AVX512, AVX2,
  SSE4.2, SWAR, and NEON; a tier that diverges is a bug,
  not a win.

## Tests

Strict API tests, plus span/lazy/secure/batch/cache/range/cond/media/URI/resume/builder/SIMD-parity
tests are consolidated via `tests/integration.rs` across `tests/cases/suite.rs`,
`tests/cases/api_and_perf.rs`, `tests/cases/avx2_uri_range_security_parity.rs`,
`tests/cases/batch_and_simd_opt.rs`, `tests/cases/builders.rs`,
`tests/cases/cache_policy.rs`, `tests/cases/cache_policy_alloc.rs`,
`tests/cases/content_and_preconditions.rs`, `tests/cases/fused_secure_and_errors_parity.rs`,
`tests/cases/hot_path_opt_tests.rs`, `tests/cases/parsers_uri_resume.rs`,
`tests/cases/perf_security_opt.rs`, `tests/cases/safety_simd_perf_regression.rs`,
`tests/cases/simd_cliffs_regression.rs`, and `tests/cases/simd_parity.rs` (plus
34 bounded Kani harnesses in `src/kani_proofs.rs`, covering modular `src/simd.rs`
+ `src/simd/*` tiers and `InitBuf`; run
`cargo test --release -p marbhttp-header` and
`cargo test --doc -p marbhttp-header`). Span API correctness is covered by
differential tests (tight == scalar on method/path/headers,
truncations, empty names at <64/=64/>64 bytes, CONNECT/Host/
IPv6/framing cases, TRUST vs full validation), not only by
the bench input.

## Lazy mode

`marbhttp_header::lazy::parse_head(buf)` (and pipelined `lazy::parse_heads_batch`) parses request line only, then finds the
blank line end with AVX512 CRLF masks, without parsing any header.
`marbhttp_header::lazy::get_header(buf, &head, b"Host")` parses one header on demand,
case-insensitive via `to_ascii_lowercase` per byte.

Lazy numbers are HEAD-ONLY, never full-parse numbers (see Modes).
Lazy is not a replacement for a bench that counts all 9 headers, it is
a replacement for a server that only needs 1-2 headers.

## Range, conditional, media, URI, and helper APIs

- **`Method` & `StatusCode`**: zero-copy typed wrappers at the crate root (`Method::from_bytes`, `as_bytes`, `is_safe`, `is_idempotent`; `StatusCode::from_u16`, `canonical_reason`, `is_informational`/`is_success`/`is_redirection`/`is_client_error`/`is_server_error`, plus `From`/`TryFrom` conversions).
- **`marbhttp_header::range`** (re-exported from `marbhttp-header-secure`): zero-allocation `no_std` RFC 9110 §13.1.5 / §14.1.2 / §14.4 range parsers and formatters (`parse_range_header`, `parse_byte_ranges_into`, `resolve_byte_ranges`, `coalesce_byte_ranges`, `resolve_byte_ranges_coalesced`, `parse_content_range`, `ContentRange::format_into`, `format_content_range`, `format_unsatisfied_content_range`, `parse_if_range`).
- **`marbhttp_header::cache`** (re-exported from `marbhttp-header-secure`): zero-dependency, `#![no_std]`-compatible, `#![forbid(unsafe_code)]` RFC 9111 + RFC 9213 HTTP Cache Policy decision engine (`CacheOptions`, `CacheRequest`, `CacheResponse`, `CachePolicyMeta`, `RevalidationHeaders`, `ExpiresHeader`, `calculate_age`, `calculate_freshness_lifetime`, `vary_matches`, `is_heuristically_cacheable_status`, `is_understood_status`, `is_cacheable_method`, RFC 9213 `CDN-Cache-Control` override for shared caches, and with `alloc`/`std`: `CachePolicy` and `RevalidationResult` with `Vary` matching and `304 Not Modified` header merging).
- **`marbhttp_header::cond`** (re-exported from `marbhttp-header-secure`): RFC 9110 / RFC 9111 conditional and caching header codecs (`HttpDate`, `parse_http_date`, `EntityTag`, `parse_etag`, `RetryAfter`, `parse_retry_after`, `Preconditions`, `evaluate_preconditions`, `Vary`, `CacheControl`, `parse_cache_control`, `parse_age`).
- **`marbhttp_header::media`** (re-exported from `marbhttp-header-secure`): RFC 9110 §8.3 / §8.4 / §12.5 MIME type, `Content-Encoding`, and `Accept` / `Accept-Encoding` / `Accept-Language` content negotiation (`MediaType`, `MediaTypeBuilder`, `encode_media_type`, `format_media_type_into`, `Accept`, `AcceptEncoding`, `AcceptLanguage`, `ContentEncoding`, `ContentCoding`, with `.negotiate(...)` and `parse_*` helpers).
- **`marbhttp_header::uri`**: SIMD-accelerated RFC 9112 §3.2 / RFC 3986 request-target and authority parsers, `UriBuilder`, structured `QueryBuilder` / `encode_query_pairs*`, path normalization, and percent-decoding (`parse_target`, `parse_target_bytes`, `parse_target_with_browser`, `parse_authority`, `parse_authority_bytes`, `parse_path_and_query`, `UriBuilder`, `QueryBuilder`, `normalize_path*`, `percent_decode*`, `is_clean_path`).
- **`marbhttp_header::content_disposition`**: RFC 6266 / RFC 8187 `Content-Disposition` parser, decoder, and injection-safe structured builder (`parse_content_disposition`, `ContentDisposition`, `ContentDispositionBuilder`, `encode_rfc8187_utf8`, `DispositionType`, `ExtValue`).
- **Connection / proxy & chunk helpers**: `is_hop_by_hop_header`, `is_connection_option`, `is_protected_forwarding_header`, `parse_chunk_size_with_max_ext`, and `span::diagnostic` (`diagnose_request`, `diagnose_request_with_config`, `diagnose_response`, `diagnose_response_with_config` with byte offsets and line/column diagnostics).
- **Re-exports from `marbhttp-header-secure`**: `altsvc`, `auth`, `browser_sec`, `cdn_cache`, `cookie`, `cors`, `csp`, `digest`, `forwarded`, `link`, `sfv`, `trace_context`, `websocket`, `parse_hsts`, `StrictTransportSecurity`, `HstsError`, `ExtensiblePriority`, `KnownHeader`, `classify_known_header`, `HeaderIndex`, `IndexedHeaderValuesIter`, `ByteSink`, `SliceSink`, `SinkOverflow`, `encode_http1_request_head`, `encode_http1_request_head_version`, `encode_http1_response_head`, `encode_http1_response_head_version`, `canonical_reason`, `RequestMethod`, `ResponseFraming`, `TypedHeader`, `CombinableTypedHeader`, typed header wrappers (`AcceptRanges`, `AccessControlAllowCredentials`, `AccessControlExposeHeaders`, `AccessControlMaxAge`, `Connection`, `ContentLength`, `Expires`, `Host`, `IfModifiedSince`, `IfUnmodifiedSince`, `LastModified`, `Location`, `MaxForwards`, `ProxyAuthorization`, `Referer`, `Server`, `TransferEncoding`, `UserAgent`), and (with `alloc` / `std`) `HeaderMap` (including `HeaderMap::with_seed`, `PartialEq`/`Eq`, `keys_len`, `get_str`/`get_all_str`, and `Entry` / `OccupiedEntry` / `VacantEntry`), `Extensions`, `HeaderKey`, `HeaderMapIntoIter`, `HeaderMapIter`, `HeaderMapKeys`, `HeaderMapValues`, `HeaderMapAllValues`, `HeaderMapStrValues`, `BoundedVecSink`, `RequestHead`, `ResponseHead`, `sanitize_hop_by_hop`, `encode_http1_request_head_map`, `encode_http1_request_head_map_version`, `encode_http1_response_head_map`, `encode_http1_response_head_map_version`.

```rust
use marbhttp_header::range::{
    format_content_range, parse_byte_ranges_into, parse_content_range, parse_if_range,
    resolve_byte_ranges, ByteRangeSpec, ContentRange, IfRange, ResolvedByteRange,
};

let mut specs = [ByteRangeSpec::From(0); 4];
let n = parse_byte_ranges_into(b"bytes=0-9, -5", &mut specs)?;
let mut out = [ResolvedByteRange { start: 0, end: 0 }; 4];
let m = resolve_byte_ranges(&specs[..n], 100, &mut out)?;
assert_eq!((m, out[0].start, out[0].end, out[1].start, out[1].end), (2, 0, 9, 95, 99));

let mut hdr_buf = [0u8; 64];
let formatted = format_content_range(out[0], Some(100), &mut hdr_buf).unwrap();
assert_eq!(formatted, "bytes 0-9/100");
assert!(matches!(parse_content_range(formatted.as_bytes())?, ContentRange::Bytes { start: 0, end: 9, complete_len: Some(100) }));
assert!(matches!(parse_if_range(b"\"etag-v1\"")?, IfRange::EntityTag(b"\"etag-v1\"")));
```

## Security

Read `SECURITY.md` for the full threat model. Short version:

- PRIMARY for untrusted input:
  `marbhttp_header::span::parse_request_secure` (or
  `parse_request_secure_default`). It parses with the span parser
  (full method bytes, path control rejection, header
  name/value range checks matching scalar on every path,
  obs-fold rejection, leading-OWS skip, trailing trim),
  validating framing in the same pass, and returning metadata
  (method, path, version, header count, parsed
  Content-Length, is_chunked, Host span, Upgrade span and an
  h2c-upgrade signal) so the caller
  never re-parses or re-searches. It rejects duplicate
  Content-Length / Transfer-Encoding / Host, CL+TE,
  malformed CL, Content-Length above `max_content_length`,
  a request-target above `max_target`,
  TE that is not exactly "chunked" by
  default, TE in HTTP/1.0, malformed Host (RFC 3986
  uri-host [:port] with a const table, single port (an
  empty port is no port),
  IPv6 brackets, no '@'/'/'/'?'/'#'), a Host whose final
  label is numeric in form (decimal, octal, 0x-hex, or a
  digit string) unless the whole Host is a canonical
  dotted-quad IPv4 address,
  a `Connection` header listing Content-Length,
  Transfer-Encoding, or Host, ANY header name
  containing '_' by default, and absolute-form authority
  != Host (after scheme default-port stripping). It requires Host for HTTP/1.1 requests only.
  Config: `SecureConfig` — prefer `SecureConfig::new().with_*()` `const fn`
  fluent builders (e.g. `with_max_head`, `with_max_headers`, `with_max_name`,
  `with_max_value`, `with_strict_no_underscores`, `with_allow_te_list`,
  `with_strict_crlf`, `with_max_leading_empty_lines`,
  `with_allow_leading_empty_crlf`, `with_allow_missing_reason_sp`,
  `with_max_content_length`,
  `with_allow_any_method`, `with_max_target`, `with_allow_browser_target`,
  plus opt-in response leniency flags). Defaults: `max_head` 64 KiB,
  `max_headers` 48, `max_name` 256, `max_value` 64 KiB,
  `strict_no_underscores` true, `allow_te_list` false,
  `max_leading_empty_lines` 0, `allow_leading_empty_crlf` false,
  `allow_missing_reason_sp` false,
  `max_content_length` 2^63 - 1, `allow_any_method` false,
  `max_target` 64 KiB, `allow_browser_target` false.
  With `RequestN<N>` / `ResponseN<N>`, `parse_request_secure_default` and
  `parse_response_secure_default` allow `N` headers; an explicit config's `max_headers` is clamped by `N`.
  The max_head limit is on header consumed length `n`,
  not on `buf.len()`, so a 2 MiB body with 500-byte
  headers passes.
- `marbhttp_header::span::parse_response_secure` (and
  `parse_response_secure_default`): single-pass fused secure response
  parsing into `Response` / `ResponseN<N>`. Enforces `max_head`,
  `max_headers`, `max_leading_empty_lines`, `strict_crlf`, duplicate
  CL/TE, CL+TE, HTTP/1.0 TE rejection, underscore rules, and RFC 9110 §15.4.5 /
  RFC 9112 §6.3 status checks (`1xx` and `204` with `Content-Length` or
  `Transfer-Encoding`, and `304` with `Transfer-Encoding`, return
  `SecureError::UnexpectedBody`; `304` with `Content-Length` is allowed as
  representation metadata while carrying no body on the wire), resetting
  `ResponseN<N>` on any error. Pass `&SecureResponseOutcome` and the
  originating `RequestMethod` directly to
  `marbhttp_body_secure::framing_from_secure_response_outcome(&outcome, method)`
  to determine body framing (`HEAD`, `2xx` `CONNECT`, and `1xx`/`204`/`304`
  -> `NoBody`, else `Chunked`, `ContentLength`, or `CloseDelimited`).

  ```rust
  use marbhttp_header::span::{
      parse_response_secure_default, Response, SecureResponseStatus,
  };

  let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
  let mut resp = Response::default();
  match parse_response_secure_default(raw, &mut resp)? {
      SecureResponseStatus::Complete(outcome) => {
          assert_eq!(outcome.code, 200);
          assert_eq!(outcome.content_length, Some(5));
          assert_eq!(resp.reason_slice(raw), b"OK");
          // Pass `&outcome` and the request method to
          // `marbhttp_body_secure::framing_from_secure_response_outcome(&outcome, RequestMethod::Other)`.
      }
      SecureResponseStatus::Partial => { /* read more bytes */ }
  }
  ```
- `marbhttp_header::span::parse_request` and `span::parse_response` (plus
  `parse_request_with_config` / `parse_response_with_config` with
  `SpanConfig::new().with_*()` for opt-in lenient syntax) are syntax-validated
  but NOT framing decisions: use them for trusted hot paths, or pair with
  `parse_request_secure` / `parse_response_secure` for untrusted input.
- Strict (`marbhttp_header::Request`/`Response`) is kept for
  strict parsing, with full token/URI/value
  tables and all `ParserConfig` options OFF by default.
- `marbhttp_header::secure` does not exist. The secure entry is
  `span::parse_request_secure`.
- Lazy: `parse_head` validates the request line and
  finds the earliest blank line correctly (immediate
  blank, LF/mixed blanks).
  Raw `get_header` still returns `None` for both "absent"
  and "malformed"; `get_header_checked` returns Err on a
  malformed line, so Ok(None) really means absent. For
  framing decisions, prefer Secure mode.
## Resumable parsing (fragmented input)

Not a fourth mode: `parse_request_resume`, `parse_request_secure_resume`,
`parse_request_secure_default_resume` (and their response counterparts
`parse_response_resume`, `parse_response_secure_resume`,
`parse_response_secure_default_resume`) are the resumable forms of Normal
and Secure, for callers feeding a growing buffer. The caller
keeps the same `out` across calls, only extends the buffer, and
carries a `ParseCursor` (fresh is the default cursor):

```rust
use marbhttp_header::span::{
    parse_request_secure_default_resume, ParseCursor, Request, SecureStatus,
};

let raw = b"GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n";
let (mut req, mut cur) = (Request::default(), ParseCursor::default());
assert_eq!(parse_request_secure_default_resume(&raw[..14], &mut req, &mut cur)?, SecureStatus::Partial);
assert!(matches!(parse_request_secure_default_resume(raw, &mut req, &mut cur)?, SecureStatus::Complete(_)));
```

- `Incomplete` leaves the validated prefix in `out` and the
  cursor inside the first unparsed line, so completed lines are
  never rescanned.
- `Ok` and any `Err` reset the cursor to default; `Err` also
  resets `out`, so a failed resume starts fresh.
- Fast path + incremental fallback: when the cursor is fresh and the
  buffer has at least 16 bytes, `parse_request_resume` /
  `parse_response_resume` and their `_secure_resume` counterparts try the
  full SIMD fast path (`dispatch_parse` / `dispatch_parse_fused`) first.
  If the input is `Incomplete` (or on subsequent calls with an in-progress
  cursor / buffer shorter than 16 bytes), they fall back to the
  incremental SWAR cursor path.
- Bound: the cursor checkpoints inside the in-progress line
  (leading empty lines, method token, request-line path, response reason
  phrase, header name, and header value),
  so a single huge line trickled byte by byte is scanned
  once across all calls, not once per call.
- Opaque cursor: `ParseCursor` encapsulates its internal state
  (construct with `ParseCursor::new()` / `Default::default()`, reset with
  `cur.reset()`), so callers cannot forge internal offsets.

## SIMD support matrix

One public entry (`span::parse_request` / `parse_request_secure`) dispatches at runtime; a tier is never taken unless its feature is detected AND, where the OS must enable registers, OS support is checked (XCR0). If detection fails, the next tier down runs — never a fault, never a silent scalar-only binary for a SIMD CPU, and never a SIMD instruction on a CPU without it.

| Family / version | Parsing role | Tier | Detection | CPUs / generations |
|---|---|---|---|---|
| SSE (1999) | No integer byte compare (`PCMPEQB` came with SSE2) — cannot parse with SIMD | None (SWAR) | Falls through the SSE4.2 gate to SWAR | Pre-2010, and any SSE-only CPU |
| SSE2 (2001) | `PCMPEQB` + `PMOVMSKB`, 16-byte blocks: the instruction base of the SSE4.2 tier, but SSE2 alone no longer gates a tier | None (SWAR) | Below the SSE4.2 gate | All x86-64 (2003+), Westmere 2010, Sandy/Ivy |
| SSE3 (2004) | Horizontal ops — not needed for masks | None (SWAR) | Below the SSE4.2 gate | Prescott, Core 2 |
| SSSE3 (2006) | `PSHUFB` shuffle, useful for nibble tables — optional, not required for masks | None (SWAR) | Below the SSE4.2 gate | Core 2, Nehalem, Westmere |
| SSE4.1 (2007) | Blend/test — not needed for masks | None (SWAR) | Below the SSE4.2 gate | Penryn, Nehalem |
| SSE4.2 (2008) | Minimum x86 SIMD tier: 16-byte block masks from `PCMPEQB` + `PMOVMSKB`. `PCMPESTRI` range search returns a first index, not a full mask, so it does not fit the block-mask design; SSE4.2 is the gate, as in httparse | SSE4.2 tier | std `sse4.2`, no_std cpuid leaf 1 ECX bit 20 | Nehalem 2008, Westmere 2010, Sandy/Ivy, Haswell+ |
| AVX (2011) | Float-only 32-byte: no 32-byte integer byte compares (added in AVX2), so no 32-byte tier | SSE4.2 tier | Passes the SSE4.2 gate, fails the AVX2 gate | Sandy Bridge 2011, Ivy Bridge 2012 |
| AVX2 (2013) | 32-byte integer byte compares, movemask | AVX2 tier | std `avx2`+`bmi1`+`bmi2`, no_std cpuid leaf 7 EBX bits 3/5/8 + XCR0 YMM | Haswell 2013, Broadwell, Skylake (client), Zen/Zen2/Zen3 |
| AVX512 F (2016) + BW (2017) + VL (2017) | 64-byte byte masks and 128/256-bit EVEX vector-length ops: F for 512-bit ops, BW for byte/word masks, VL for narrower vector-length AVX-512 ops | AVX512 tier | std `avx512f`+`avx512bw`+`avx512vl` (plus `avx2`+`bmi1`+`bmi2`), no_std cpuid leaf 7 EBX bits 16/30/31 + XCR0 ZMM | Skylake-X 2017, Cascade Lake, Ice Lake, Zen4/Zen5 |
| AVX512 CD/DQ/VBMI/VBMI2/VNNI/BITALG/VPOPCNTDQ/BF16/FP16 | Conflict-detect, double/quad, byte permute, VNNI, bit algorithms, popcount, BF16/FP16 — none needed for colon/CR/LF/bad-byte masks | AVX512 tier (F+BW+VL only) | Not required; not a gate | Ice Lake+, Sapphire Rapids+ |
| AVX10.1 (2025) | 512-bit version, backward compatible with AVX512 — the AVX512 tier runs unchanged | AVX512 tier | Not detectable on stable Rust; AVX512F/BW/VL detection is the stable path | Diamond Rapids, Panther Lake |
| AVX10.2 (2026+) | New instructions, none a byte-search, colon, or tchar instruction that changes parsing | AVX512 tier | Same stable-Rust limitation as AVX10.1 | Future AVX10.2 CPUs |
| Intel AMX (2023) | Tile-matrix accelerator: matrix work, not byte parsing | None for parsing; AVX512 tier on AMX CPUs | Passes the AVX512F/BW/VL gate | Sapphire Rapids 2023, Emerald Rapids, Granite Rapids |
| NEON base (ARMv7 2010 / ARMv8) | 16-byte byte compares, sufficient for parsing | NEON tier (any-check per 16B block + shared SWAR exact-position scans, so NEON cannot change a verdict) | ARMv8 (aarch64): mandatory, no detection needed. ARMv7 32-bit: not gated, falls through to SWAR | A57/A72, Graviton1/2, Apple Silicon (all) on the NEON tier; 32-bit ARMv7 builds run SWAR (same verdicts) |
| NEON extensions (ARMv8.1+, FP16) | Dot product, rounding, FP16 — not needed for byte parsing | NEON tier (base only) | Not gated | ARMv8.1+, Graviton2+ |
| SVE / SVE2 (ARMv8.2-A+ / ARMv9) | Variable-length vectors (128–2048 bit, predicated). Stable Rust has no SVE intrinsics (nightly only) | NEON tier on SVE/SVE2 CPUs (all SVE CPUs also have NEON) | No SVE path on stable builds | Graviton3 (SVE, 2022), Graviton4 (SVE2, 2024), Fujitsu A64FX, Neoverse V-series |
| SME / SME2 (Apple M4, ARMv9) | Streaming SVE + matrix (ZA tiles): matrix work, not byte parsing | None for parsing; NEON tier on SME CPUs | Not gated for parsing | Apple M4+ |
| SWAR (all CPUs, SIMD-disabled) | Software SIMD: u64 chunks (u128 only for values >128B), no intrinsics, no feature detection. The guarantee for every other CPU (32-bit x86/ARM, RISC-V, WASM without SIMD128, any CPU with SIMD disabled at runtime) and for SIMD-disabled builds. Same verdicts as every SIMD tier | SWAR fallback | No detection needed. i686 takes the AVX2 tier when present, then SSE4.2, and otherwise falls straight to SWAR | Every CPU from 2010 onward, including 32-bit, SIMD-disabled, and unknown arches |
| WASM SIMD128 / RISC-V V | 128-bit vectors / variable vectors, not implemented as dedicated tiers | SWAR fallback | Not gated | WASM, RISC-V |

## License and attribution

Licensed under either of MIT or Apache-2.0, at your option
(see `LICENSE-MIT` and `LICENSE-APACHE`).

The strict parser in this crate is derived from
[httparse](https://github.com/seanmonstar/httparse)
(Copyright (c) 2015-2026 Sean McArthur and httparse
contributors), used under the same MIT OR Apache-2.0 terms.
The span and secure parsing paths are original to this crate.
