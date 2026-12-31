# marbhttp-header security

## Threat model

Attacker controls every byte of the input buffer, including its length
(up to the limits below), its headers, and its truncation point. The
attacker does not control the caller's header array, the caller's
buffer lifetime, or the code that runs after parsing. A panic is a
denial of service, not a memory-safety bug, but this crate aims
for zero panics on attacker input in the shipped paths.

## Scope: HEAD parser only

This crate parses heads, not requests. Body decoding and body
security live in `marbhttp-body` (Normal) and
`marbhttp-body-secure` (secure); a caller that feeds body bytes
to a head parser and trusts the result has a framing bug, not a
parser bug. Secure head validation returns framing metadata
(`content_length`, `is_chunked`) precisely so the caller can
hand the body to the matching body crate without re-parsing.

## Which API for untrusted input

| API | Use for untrusted input? | Why |
|---|---|---|
| `marbhttp_header::{Request, Response, Header}` (strict, default) | Yes, with the limits below | Full token/URI/value tables, UTF-8 URI check, trailing trim, `ParserConfig` options all OFF by default, `Partial`/`TooManyHeaders` with the strict API's semantics |
| `marbhttp_header::span::parse_request_secure` / `parse_request_secure_default` | Yes, PRIMARY for untrusted input | Span parse (method whitelist, path control rejection, header name/value tchar checks, obs-fold rejection, leading-OWS skip, trailing trim, all matching scalar on every path) plus framing validation, returning metadata (method, path, version, header count, parsed Content-Length, is_chunked, Host span) so the caller never re-parses or re-searches. See "Secure config" below. |
| `marbhttp_header::span::parse_request` (tight, syntax only) | Trusted hot paths, or as the first stage of `parse_request_secure` | Syntax-validated on every path (see above), but it does NOT decide framing: duplicate Content-Length / Transfer-Encoding / Host, CL+TE, malformed CL, TE not chunked, Host validity, and absolute-form authority matching are all in `parse_request_secure`, not here. Do not use it alone to decide a body length for an untrusted peer. |
| `marbhttp_header::lazy::{parse_head, get_header}` | No, for security headers, except via `get_header_checked` | `parse_head` validates the request line and finds the earliest blank line correctly (immediate blank, LF/mixed blanks), but it does NOT validate header names/values. Raw `get_header` returns `None` for both "absent" and "malformed", so `None` is never proof of absence. `get_header_checked` returns Err on a malformed line, so Ok(None) really means absent. For framing decisions, prefer Secure mode. |

## Modes: exactly three — never mix their numbers

Lazy (`lazy::parse_head` + `get_header`, head-only, partial),
Normal (`span::parse_request`, eager full syntax),
Secure (`span::parse_request_secure`, eager full + framing).
There is no fourth mode and no untrusted-headers validator.
For secure verdicts use eager Secure; lazy is for head-only,
non-framing lookups.

This is the official mode definition. A performance number is
meaningless without its mode label, and a security claim for one
mode must never be borrowed by another.

### A lazy head number is not a full-parse number

A lazy figure is `parse_head` + one `Host` lookup: request line
+ header range + one on-demand header, no full header parsing,
no framing validation. Any table that puts a lazy number next
to a full-parse number without the "head-only" label is
mislabelled.

### NORMAL = `span::parse_request`, syntax-only full parse

Normal parses ALL headers into spans (`marbhttp-header/src/span.rs`).
Its checklist, each covered by tests in `marbhttp-header/tests/`
(`suite.rs`, `api_and_perf.rs`, `content_and_preconditions.rs`,
`parsers_uri_resume.rs`, `builders.rs`, and `simd_parity.rs`, plus the
differential tests around it):

- Method: any token method (tchar bytes ended by one
  space). The 9-method whitelist (GET POST HEAD PUT
  DELETE CONNECT OPTIONS TRACE PATCH) lives in Secure
  only: Normal accepts `DELEXY`, `CONNXXX`, `OPTIxxx`,
  `TRACx`, `PATCx` and extension methods (PROPFIND, PURGE,
  QUERY); Secure rejects all of them with `UnknownMethod`.
- Path: bytes 33..=126, ASCII-only (`path_valid` in `span.rs`,
  shared across scalar/SIMD/lazy paths so they cannot drift). A high
  byte is `Invalid` wherever it appears, truncated or
  complete, because no continuation byte can make it valid;
  only a clean ASCII prefix at EOF is `Incomplete`.
- Header name: tchar only (the token table, same as
  strict). Empty name rejected on every path, including
  the <64-byte fallback.
- Header value: TAB or bytes > 31, != 127. Controls and DEL
  rejected.
- Obs-fold: a line starting with SP or TAB is `Invalid`,
  never a header named " Foo".
- Verdict consistency: AVX512, scalar, and lazy paths return
  the SAME verdict, including truncation: a bad byte before
  the colon/line-end is `Invalid` even when the buffer ends
  right after it; only a clean truncation is `Incomplete`.
  A completed bad header is never masked by later truncation.
- Stale output: on any error, `count == 0` and method/path/
  version are default, so a reused `Request` (as benches
  do) never shows the previous success after a failure.
- Caps: head > 1 MiB is `Invalid` (u32 spans); a 49th
  header is `TooManyHeaders` in syntax (see Secure for `TooLarge`).
- Normal does NOT do framing: duplicate CL/TE/Host, CL+TE,
  malformed CL/TE values, Host RFC validity, target forms,
  known-method whitelist, tchar-minus-underscore, strict
  CRLF. Those are Secure only. If Normal started doing
  them, it would BE Secure, and cost what Secure costs.
  A Normal number must never be presented as a secure
  number, and vice versa.

### SECURE = `span::parse_request_secure`, framing on top of Normal

Everything in Normal, PLUS: known methods only by default
(unknown method is `UnknownMethod`, checked before version
and framing; `allow_any_method` lifts the whitelist, but
the method must still be a token, else `MalformedMethod`),
request-target ASCII-only (RFC 9112 §3.2 forms
over RFC 3986 pchar, pchar-checked: bytes outside pchar
and malformed pct sequences are `MalformedRequestTarget`;
a raw byte >= 0x80 fails Normal
syntax on the parse path and is `MalformedRequestTarget`
for caller-supplied spans; non-ASCII travels
percent-encoded), duplicate CL/TE/Host, CL+TE
together, malformed CL (sign, space, comma, empty,
non-digit, u64 overflow), CL capped at `max_content_length`
(default 2^63 - 1, else `ContentLengthTooLarge`), TE exactly
`chunked` by default
(list ending in chunked only with `allow_te_list`, and
never `chunked, chunked`), TE rejected in HTTP/1.0, CL/TE
rejected for 1xx/204 and for CONNECT when status/method
is known (and TE rejected for 304; `304 Not Modified` allows
`Content-Length` as RFC 9110 §15.4.5 representation metadata
while still framing as `NoBody`), Host per RFC 3986 (reg-name brackets rejected,
IPv6 really validated: at most one `::`, at most 8 groups,
1-4 hex digits per group, embedded IPv4 counts as 2 groups
and must be last, '%' zone IDs rejected; a host a resolver
would read as an IP but that is not canonical dotted-decimal
IPv4 is rejected per RFC 3986 §7.4: octal, hex, short, and
single-number forms such as `0177.0.0.1`, `0x7f.0.0.1`,
`127.1`, and `2130706433`), Host required
for HTTP/1.1 only, absolute-form authority == Host
(case-insensitive, with the scheme default port stripped:
`http://example.com:80/` matches `Host: example.com` and
vice versa; no trailing-dot normalising), CONNECT
authority-form requires
a port AND Host equality when Host is present (a bare
`CONNECT example.com` and a `CONNECT internal-vault.corp:443`
with `Host: public-allowed.com:443` both fail; CONNECT
keeps the literal policy, no default-port stripping),
a `Connection` header listing `Content-Length`,
`Transfer-Encoding`, or `Host` is rejected (`ConnectionListsFramingHeader`:
a proxy honoring the token would strip the framing header
while the backend still frames on it), request-
target forms, tchar-minus-underscore names, strict CRLF
(span-based, O(headers)), leading empty lines rejected by default
(`max_leading_empty_lines` default 0; opt-in via
`allow_leading_empty_crlf` for RFC 9112 §2.2 or a non-zero cap),
48-header cap mapped to `TooLarge` in secure mode, by the
parser itself, not by a post-hoc recount: the parser
returns an internal `TooManyHeaders` signal exactly when
it reaches a 49th header line (scalar, tiny fallback, and
tight AVX paths alike); secure maps only that signal to
`TooLarge`, syntax maps it to `Invalid`. A malformed
header before the cap fails first with `Parse(Invalid)`
and is never flipped to `TooLarge` by later headers, so
the verdict does not change with TCP segmentation:
a bad header fails the same on a short prefix and on
the full buffer, and
`header_slice_checked` for untrusted span use
(`header_slice` itself is for the same buffer
used for parsing).
Secure is slower because it does this work on top of parsing.

### LAZY = `lazy::parse_head` + `get_header`, partial mode only

Lazy parses the request line and finds the header range,
then parses ONE header on demand. It is NOT a full parse
mode and must never appear in a full-parse table without
the "head-only" label. `parse_head` does not validate
header names/values; raw `get_header` returns `None` for
both absent and malformed lines. `get_header_checked`
returns `Err` on malformed lines, so `Ok(None)` means
genuinely absent. Partial cost: when the SIMD blank search
returns None, `parse_head` returns `Incomplete`
directly.

## Guarantees the parser itself makes

- No overread: every AVX load is either at a block start with 64
  (AVX512) or 32 (AVX2) bytes remaining, or at the overlapping tail
  `total - 64` / `total - 32` when `total` is at least that large.
  Small inputs use scalar code. No masked load that could fault at a
  page boundary is used.
- No header-array overflow: strict returns `TooManyHeaders` before
  writing past the caller's array; the span parser returns `Invalid` before
  writing a 49th header into `[Header; 48]`.
- No `u32` truncation in span/lazy: the cap bounds the
  HEAD, not the buffer: `span::parse_request` parses at
  most the first `MAX_TOTAL = 1_048_576` bytes, so a
  larger buffer with a small head parses, while a head
  that does not complete within the cap is `Invalid`;
  `lazy::parse_head` rejects any input larger than the
  cap with `Invalid`. After those checks, every `pos as
  u32` is provably safe.
  `lazy::get_header` also rejects a caller-forged head whose
  start/end lie outside the buffer, instead of underflowing
  `buf.len() - hs` and loading past the buffer.
- No panic on attacker input in the shipped paths.
  Where an invariant is a caller contract on an `unsafe` helper, the
  code checks bounds before entering `unsafe` (in `simd.rs`, `span.rs`,
  `lazy.rs`, `media.rs`, and the uninit-header shrink in `lib.rs`).
  Those checks exist so a future caller bug cannot become memory unsafety.
- Incomplete vs Invalid is preserved: a buffer ending mid-line, or
  with a lone CR at the end, is `Incomplete` (more bytes may arrive),
  not `Invalid` and not a success. A CR not followed by LF inside
  the buffer is `Invalid` (strict: `NewLine`/`HeaderValue`/`Status`
  as appropriate).

## Dispatch hierarchy, SWAR, and verdict parity

- One public entry, runtime dispatch, never a faulting path:
  `span::parse_request` dispatches per architecture. x86_64:
  AVX512 (64-byte blocks) -> AVX2 (32-byte) -> SSE4.2 (16-byte) ->
  SWAR. x86 32-bit: AVX2 -> SSE4.2 -> SWAR (std builds; no_std i686 falls straight to SWAR, see matrix; `simd.rs` imports per-arch). aarch64: NEON (16-byte
  any-check + the shared SWAR exact-position scans, so NEON
  cannot change a verdict) -> SWAR. Other arches: SWAR.
  AVX (float-only, no integer byte compares) is deliberately
  NOT a tier: an AVX-only CPU uses SSE4.2. SVE/SVE2 is NOT
  implemented on stable Rust (its intrinsics are nightly-only),
  so an SVE2 CPU falls back to NEON, then SWAR -- correct, never
  an untested path. When SIMD is disabled or absent at runtime
  (XCR0/OS support missing, feature absent), dispatch falls to
  SWAR, never to a slow per-byte loop and never to a path that
  would fault. There is no per-byte header loop fallback.
- SWAR (the portable guarantee): 8-byte u64 chunks, with a
  16-byte u128 loop only for values longer than 128 bytes
  (64-bit constants are immediates, 128-bit constants load
  from memory). No CPU feature detection, no
  intrinsics, safe Rust, scalar tail for the last <8 bytes.
  On 32-bit it is u64 throughout. SWAR is the portable guarantee
  without SIMD.
- Verdict parity is tested, not assumed: the same corpus
  (chunk boundaries, bad bytes at every offset, truncations,
  header cap) must give the same accept/reject on AVX512,
  AVX2, SSE4.2, SWAR, and NEON. The multi-tier SIMD build/test matrix
  (scalar, x86-64-v2, x86-64-v3, AVX2 without BMI, AVX-512, and aarch64
  NEON) plus `sec_diff` and `difffuzz` enforce this across tiers; the
  tier functions are `pub(crate)`, so no public API exists to
  force a wrong tier from outside. SVE2 is not available on stable Rust.
- SWAR value scan: a chunk with no EOL and no bad byte (only TABs,
  which are allowed in values) is skipped, not returned as EOL:
  returning EOL there would shift `0x80 << 64` (a panic in debug
  builds, a silent value truncation in release). The test
  compares full outputs (result, count, spans), not verdicts only.

## Secure-mode guarantees

- Request-target form (secure only, not syntax): origin-form
  (starts '/'), absolute-form (scheme://authority, authority
  validated even without Host, and equal to Host when Host is
  present), asterisk ('*' only for OPTIONS), authority-form
  (host[:port], only for CONNECT). Rejected: '//evil.com/path'
  (protocol-relative), 'http:/evil.com' (single slash),
  'http:evil.com' (scheme without '//'), 'evil.com/path'
  (slash without leading slash), any target containing '#'
  (fragment), CONNECT with origin/absolute, '*' with non-OPTIONS,
  authority with non-CONNECT, and absolute-form with userinfo
  ('user@') even in HTTP/1.0 without Host.
- Header names (secure only): RFC 9110 tchar, AND NOT '_' when
  `strict_no_underscores = true`. The tchar table includes '_',
  so using it alone would still allow '_': secure checks '_'
  separately. When `strict_no_underscores = false`, '_' as tchar
  is allowed for custom headers, but a name that normalises
  ('_' -> '-') to a security header is still rejected.
  Rejected examples: 'Content-Length;foo', 'Transfer-Encoding(x)',
  'Host/x', high-byte names (0x80-0xFF).
- Bare line endings (secure only, `strict_crlf = true` default):
  any bare LF (LF not preceded by CR) or bare CR (CR not
  followed by LF) in the request line or header lines is
  `BareLineEnding`. Opt-out is explicit (`strict_crlf = false`).
- Response framing (validator, not a full response parser):
  `validate_response_headers` takes the actual
  response version and status. TE in HTTP/1.0 responses is
  rejected.
  CL/TE in 1xx and 204 responses, and TE in 304 responses, are rejected when status is
  known (`UnexpectedBody`), while `Content-Length` on 304 is allowed as RFC 9110 §15.4.5
  representation metadata (with `NoBody` wire framing); when status is None, that check is
  skipped and documented as caller responsibility, not silently
  assumed to be 200. CONNECT requests with CL/TE are rejected
  in secure mode (`UnexpectedBody`).
- TE list duplicate: with `allow_te_list = true`, 'chunked,
  chunked' is rejected (chunked must appear exactly once, as
  the last token). Without the list option, TE must be exactly
  'chunked' (case-insensitive, after trim).
- Port policy: absolute-form authority vs Host uses
  case-insensitive equality with the scheme default port
  stripped (:80 for http, :443 for https, exact suffix
  only). Trailing-dot normalisation ('example.com.' as
  'example.com') is NOT applied for authority matching,
  even though 'example.com.' alone is a valid Host value.
  CONNECT keeps the literal policy (no default-port
  stripping).

## Behavioral notes

- Secure stale output: on any error, `parse_request_secure` resets `out` (count == 0); on `Ok(Partial)` it keeps the entry-reset state. On a secure error, `out` is scratch, not a result.
- Truncated path: a clean ASCII prefix at EOF is `Incomplete`; any byte outside 33..=126, including a high byte in an incomplete UTF-8 tail, is `Invalid`. Same verdict on scalar, tight, and lazy paths.
- `get_header_checked`: an empty-name line is `Err(Invalid)` for any query, so `Ok(None)` means genuinely absent and all lines well-formed; it validates every line and remembers the first match. Raw `get_header` is first-match-wins; its `None` means absent-or-malformed.
- Header cap as a parser signal: the parser skips leading empty lines before counting, so 48 headers plus a leading line is `Complete` and a 49th header is `TooLarge` (default `Request`; `RequestN<N>` caps at N). A bad header before the cap fails first with `Parse(Invalid)` at every prefix length.
- IPv6: the validator is a tokenizer — a single ':' is a separator only after a group, exactly one "::" is allowed, at most 8 groups, 1-4 hex digits each, an embedded IPv4 counts as 2 groups and must be last, '%' zone IDs are rejected. "[::1:]", "[1::2:]", "[:1::]", "[:::1]", "[1:::2]", "[1::2:3:4:5:6:7:8]" are rejected; "[1::2:3:4:5:6:7]" is accepted.
- `header_slice_checked` returns `Option`, validating index and both spans against `buf.len()` with checked addition, so off+len overflow is `None`, not a panic.
- Leading empty lines: Secure caps them at `SecureConfig.max_leading_empty_lines` (default 1, `TooManyLeadingEmptyLines` above it); syntax-only keeps unlimited skipping. The counter stops after limit+1, so a 64 KiB block of '\n' costs O(limit).
- Trust mode (internal only): when headers come directly from `parse_request` in the same `parse_request_secure` call, trim, value-control, and name-token re-checks are skipped, because syntax already trimmed, rejected value controls, and validated names as tchar. Framing checks are never skipped. The response validator uses trust=false and does the full checks.
- Lazy Partial: SIMD None returns `Incomplete` directly, with no scalar rescan in the release path.

## What the parser does NOT do — caller responsibilities

These are framing decisions the parser
cannot make for a downstream; the caller must handle them:

1. **Body framing.** The parser does not read a body. Use
   `parse_request_secure` (which rejects the ambiguous
   combinations and returns the parsed Content-Length /
   is_chunked / Host) and then frame the body exactly once,
   from that metadata, with no second interpretation. Do not
   re-parse Content-Length from a raw header string after
   validation; that is how a second parser's trimming rules
   desync from the first.
2. **HEAD responses and 2xx CONNECT-tunnel responses.** The Secure response validator takes no request method, so it cannot know a response is to a HEAD request or inside a CONNECT tunnel, where no body is allowed regardless of CL/TE. The caller must suppress body framing for HEAD responses and for 2xx responses to CONNECT, even when validation passes with CL/TE metadata.
3. **Total size, header count, line length.** Strict parsing has
   no total-size limit of its own; it is bounded only by the
   caller's buffer and header array. Before calling, enforce:
   total header block <= 1 MiB, headers <= 100 (or your own
   documented limit, with the array to match), and any single
   header value <= 64 KiB if you use Secure (its
   `SecureConfig` defaults are `max_head` 64 KiB,
   `max_headers` 48, `max_name` 256, `max_value` 64 KiB).
   Do not feed an unbounded stream into a growing buffer.
4. **CRLF-only downstreams.** Strict parsing accepts LF-only line
   ends. Secure mode does
   NOT: with `strict_crlf = true` (default), it rejects bare
   LF/CR in the request line and header lines, checked via
   line terminators from spans (O(headers), not a byte scan:
   syntax already rejects bare CR inside names/values/paths,
   so only terminators can be bare). If your downstream
   requires CRLF and you use strict (not Secure mode),
   enforce CRLF-only at your framing layer; do not assume
   the parser already did.
5. **Chunk extensions.** `parse_chunk_size` enforces RFC 9112 §7.1.1
   chunk-extension grammar (`*( BWS ";" BWS token [ BWS "=" BWS
   (token / quoted-string) ] )`) and rejects trailing whitespace before
   `CRLF`. For `httparse` / RFC compatibility its extension length is
   bounded only by `buf.len()`; for untrusted input, use
   `parse_chunk_size_with_max_ext` (or `marbhttp_body::parse_chunk_size_line`)
   to enforce an explicit extension byte cap. Extension payloads are still
   skipped rather than parsed into application semantics.
6. **Different buffers for span slices.** `Request` spans are
   offsets into the buffer that was parsed. Calling
   `method_slice` / `path_slice` / `header_slice` with a different
   buffer is a caller bug and will panic on bounds, not silently
   return another request's data. Keep the parsed buffer alive
   and pass the same slice.
7. **ParserConfig options are opt-in and dangerous.** Enabling
   obsolete folding, spaces after a header name, space before the
   first header name, or ignore-invalid-headers changes what is
   accepted. For untrusted input, leave all of them OFF (the
   default). Enabling any of them is a deliberate compatibility
   choice, not a security default, and must be reviewed against
   your downstream's behaviour.

## Secure config

`SecureConfig` defaults, all tunable:

- `max_head = 65_536` (64 KiB), `max_headers = 48` (the span
  array size), `max_name = 256`, `max_value = 65_536`,
  `strict_no_underscores = true`, `allow_te_list = false`,
  `strict_crlf = true` (bare LF/CR in the request line
  and header lines are rejected in secure mode; set false
  only to explicitly opt into LF-tolerant behaviour),
  `max_content_length = 2^63 - 1`, `allow_any_method = false`,
  `max_target = 65_536`, `allow_browser_target = false`.
- `max_head` is measured on the header consumed length `n`,
  NOT on `buf.len()`: a POST with a 2 MiB body in the same
  buffer passes if its headers are 500 bytes, because only
  the header prefix (up to `max_head + 1` bytes) is parsed.
  If headers are not complete within `max_head + 1` bytes,
  the result is `TooLarge`, not `Partial`. `max_head` cannot
  exceed `MAX_TOTAL = 1_048_576`, because spans are
  `u32`; a config above that is clamped to 1 MiB, fail-closed.
- WHY 64 KiB: Nginx's per-header
  buffers are 8 KiB and Envoy's default max request headers
  are about 60 KiB, so 64 KiB is in the same family as
  production defaults, while still accommodating large
  cookies and JWT Authorization headers that a 16 KiB
  default would reject in real traffic.
- WHY Incomplete re-parse is a caller responsibility:
  a stateless parser re-parses from byte 0 on every Partial.
  A slowloris that feeds a header byte by byte up to
  `max_head` makes the parser scan O(n^2) bytes: about
  500 GB at 1 MiB (1,048,576^2 / 2), about 2 GB at 64 KiB,
  about 128 MB at 16 KiB. The 64 KiB default bounds that
  worst case, it does not solve it. A caller that re-parses
  on Partial MUST pair this with a timeout and a max buffer;
  do not present the parser alone as a slowloris solution.
  A resumable parser exists: `parse_request_resume` /
  `parse_request_secure_resume` (and response counterparts
  `parse_response_resume` / `parse_response_secure_resume`)
  keep a `ParseCursor` across
  Partial results, so completed lines are never rescanned
  and the in-progress line is scanned once across calls
  (the cursor checkpoints inside the current header name,
  header value, request-line path, and response reason phrase). The single-shot entries above re-parse
  from byte 0, so their callers need the timeout
  and max buffer.

## Secure entry

The secure entries are `span::parse_request_secure` (for requests) and `span::parse_response_secure` (for responses). Both parse with the span parser, validating framing in the same single pass, and return start-line spans/status plus framing metadata (parsed `Content-Length`, `is_chunked`, `Upgrade`, `h2c_upgrade`, and `Host` for requests), so the caller never re-parses or re-searches.

- Method whitelist first (requests): unknown methods fail with `UnknownMethod` before any framing check. `allow_any_method` lifts the whitelist; the method must still be a token.
- Host (requests): validated per RFC 3986 uri-host [:port] with a const table, single port colon, IPv6 brackets, no '@'/'/'/'?'/'#'. An empty port (`example.com:`) is no port (RFC 3986 port is *DIGIT); CONNECT still requires a non-empty port. Ambiguous IP forms (RFC 3986 §7.4) are rejected. Any header name containing '_' is rejected by default; with `strict_no_underscores = false`, a name that normalises to a security header is still rejected.
- Request-target (requests): form-checked per RFC 9112 §3.2 with RFC 3986 pchar bytes, and capped at `max_target`.
- Content-Length: digits only, capped at `max_content_length`. A request with neither Content-Length nor Transfer-Encoding has an empty body (RFC 9112 §6.3) and is accepted, for every method.
- A `Connection` header listing Content-Length, Transfer-Encoding, or Host is rejected.
- Transfer-Encoding: exactly "chunked" by default; rejected in HTTP/1.0 (for both requests and responses); a list ending in chunked only with explicit `allow_te_list = true`.
- Host is required for HTTP/1.1 requests only (not 1.0, not responses); `parse_response_secure` and `validate_response_headers` do not require Host and do no absolute-form matching.
- Response status framing (RFC 9110 §15.4.5 / RFC 9112 §6.3): `parse_response_secure` rejects `Content-Length` or `Transfer-Encoding` on `1xx` and `204` responses, and `Transfer-Encoding` on `304` responses, with `SecureError::UnexpectedBody` (`304 Not Modified` allows `Content-Length` as representation metadata while still carrying no message body on the wire). Passing `&SecureResponseOutcome` and the originating `RequestMethod` to `marbhttp_body_secure::framing_from_secure_response_outcome(&outcome, method)` enforces full RFC 9112 §6.3 status and method precedence (`HEAD`, `2xx` `CONNECT`, and `1xx`/`204`/`304` -> `NoBody`, else `Chunked`, `ContentLength`, or `CloseDelimited`).
- Limits are on the consumed header length `n`, not on `buf.len()`: a POST or 200 response with a 2 MiB body in the same buffer passes if its headers fit `max_head`. Both complete and incomplete heads exceeding `max_head` return `SecureError::TooLarge`, and `RequestN<N>` / `ResponseN<N>` is reset on every error.
- Dispatch is by name length first (Host 4, Content-Length 14, Transfer-Encoding 17), then one case-insensitive compare per header; TE bytes and Host characters use const tables.
- Errors are granular: each framing failure is a distinct `SecureError` variant, so a caller can count rejections by variant for Prometheus / OpenTelemetry without parsing strings.

## Out of scope for Secure mode (named, not left as open bugs)

- TLS, authentication, authorization, and body parsing
  (chunked body decoding, multipart, decompression) are
  downstream responsibilities, not parser bugs. The parser
  returns framing metadata; the caller must decode the body
  exactly once from that metadata.
- CRLF-only downstreams and chunk extensions: see items 4
  and 5 under "What the parser does NOT do — caller
  responsibilities" above; they are strict-API compatibility
  decisions.
- Response body suppression for `HEAD` and `2xx CONNECT`:
  `span::parse_response` / `span::parse_response_secure` (plus
  `parse_response_secure_default`) and their resumable
  `ParseCursor` counterparts (`span::parse_response_resume`,
  `span::parse_response_secure_resume`, and
  `span::parse_response_secure_default_resume`) provide full
  single-shot and incremental span response parsing with fused
  framing validation (`SecureResponseOutcome` /
  `SecureResponseStatus`), and `marbhttp-body` /
  `marbhttp-body-secure` provide body decoding
  (`framing_from_secure_response_outcome`). However, `HEAD` and
  `2xx CONNECT` responses have no message body per RFC 9112 §6.3
  and cannot be identified from the response head alone, so
  suppressing body reads for those responses remains the
  caller's responsibility.
- AVX2 / ARM NEON dispatch: implemented (see "Dispatch hierarchy, SWAR, and
  verdict parity" above). SVE/SVE2 are future work
  (nightly-only intrinsics), not claimed.
- `#![no_std]` as default: `no_std` is supported across architectures
  via `--no-default-features` (x86_64 runtime CPUID + XCR0, aarch64
  NEON, and portable SWAR fallback on all other targets), and
  `--no-default-features --features alloc` enables `HeaderMap`,
  `encode_http1_*_head_map`, and `uri::*_cow` without `std`, while `std`
  remains the default feature set.
- A resumable / stateful parser: shipped as `ParseCursor` with
  `parse_request_resume` / `parse_request_secure_resume` and
  `parse_response_resume` / `parse_response_secure_resume`
  (SIMD fast path on fresh buffers >= 16 bytes with incremental
  SWAR cursor fallback on `Incomplete`). Incomplete re-parse from
  byte 0 remains the behavior of the single-shot entries (see
  "Secure config" above).
- Unsafe code is isolated to `marbhttp-header/src/{simd,span,lazy,media,lib}.rs`,
  every `unsafe` block carrying a `// SAFETY:` comment; `marbhttp-header-secure`
  enforces `#![forbid(unsafe_code)]`.

## Limits summary

- For Secure mode, feed headers up to the configured
  `max_head` (default 64 KiB), not 1 MiB, unless you have
  tuned the config deliberately. For strict, feed at most
  1 MiB of header bytes.
- Use a header array of at least the number of headers you accept,
  and reject `TooLarge` / `Invalid` at the 49th header (default
  `Request`) or the (N+1)th (`RequestN<N>`), and `Invalid`
  at your array size (strict), without retrying with a larger
  array on the same request unless you re-validate from scratch.
- Never reuse a parsed header slice after the input buffer is freed
  or mutated; all strict headers and spans borrow the input.
- Never use raw span or raw lazy results to decide
  `Content-Length`, `Transfer-Encoding`, or `Host` for an
  untrusted peer. Use `span::parse_request_secure` (primary)
  or strict/secure for those decisions.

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
| SWAR (all CPUs, SIMD-disabled) | Software SIMD: u64 chunks (u128 only for values >128B), no intrinsics, no feature detection. The guarantee for every other CPU (32-bit x86/ARM, RISC-V, WASM without SIMD128, any CPU with SIMD disabled at runtime) and for SIMD-disabled builds. Same verdicts as every SIMD tier | SWAR fallback | No detection needed. i686 takes AVX2, then SSE4.2, and otherwise falls straight to SWAR | Every CPU from 2010 onward, including 32-bit, SIMD-disabled, and unknown arches |
| WASM SIMD128 / RISC-V V | 128-bit vectors / variable vectors, not implemented as dedicated tiers | SWAR fallback | Not gated | WASM, RISC-V |
