# Security audit — marbhttp-header (giant-level hardening round)

> Note (2026-10-26, line-count round): this is a historical
> report. References to `src/secure.rs` describe the code as
> it was in that round; that module has since been DELETED
> (superseded by `fast::parse_request_secure`), so do not
> follow those references to a current file.

Scope: `src/lib.rs`, `src/bytes.rs`, `src/scan.rs`, `src/simd.rs`,
`src/headers.rs`, `src/lines.rs`, `src/fast.rs`, `src/fast2.rs`,
`src/lazy.rs`, and the new `src/secure.rs`. Every finding below was
verified with a concrete input or a code read before it was called a
bug. Findings marked "not a bug" were checked the same way and are
kept here so a reviewer does not re-open them.

## F-1 — Fast/tight accepts obs-fold lines starting with a space — BUG, FIXED

- Severity: high (request smuggling). Proof input (AVX path, >=64 bytes):
  `GET / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n Transfer-Encoding: chunked\r\n\r\n`
  Before fix: fast returned `Ok(83)`, headers
  `Host=a.example`, `Content-Length=5`, `" Transfer-Encoding"=chunked`.
  Strict on the same input: `Err(HeaderName)`. A caller looking for
  exact `Transfer-Encoding` misses it, while a fold-aware downstream
  merges the line into the previous header's value.
- Tab variant: AVX path already rejected tab (`b0 < 32`), strict
  also rejected it, so tab was not a bug on that path — but the
  tiny scalar fallback in `fast2.rs` accepted both space and tab.
- Fix: in `fast2.rs`, reject `b' '` (and `b'\t'` in the scalar
  fallback) at a header line start with `Invalid`, in both paths.
  Test: `secure::tests::fast_fold_rejected` (AVX, tiny space, tiny
  tab). Speed cost: within noise, not a regression.

## F-2 — Lazy `get_header` hides a folded security header — REAL, DOCUMENTED + DETECTOR ADDED

- Proof: on the F-1 input, `lazy::get_header(buf, head,
  b"Transfer-Encoding")` returned `None` while `Content-Length`
  returned `Some("5")`. `get_header` returns `Option`, so it cannot
  distinguish "absent" from "malformed".
- Fix chosen, not a silent signature change: `lazy::has_folded_line`
  was added; a caller using lazy for a security header must call it
  first and reject on `true`. The secure helper does not use lazy
  at all. `SECURITY.md` states this explicitly. No change to
  `get_header`'s return type was made, to avoid breaking its API.

## F-3 — `u32` span truncation on inputs > 4 GiB — BUG CLASS, FIXED BY LIMIT

- Proof by code, not by allocating 4 GiB: `fast.rs`, `fast2.rs`,
  and `lazy.rs` all did `pos as u32` / `len as u32` with no bound on
  `buf.len()`. A buffer larger than `u32::MAX` would have truncated
  a span and made `method_slice`/`header_slice` index the wrong
  bytes (or panic on bounds, depending on the values).
- Fix: `fast2::MAX_FAST_TOTAL = 1_048_576`. `fast::parse_request`,
  `fast2::parse_request_tight`, and `lazy::parse_head` all return
  `Invalid` above it. Test: a 1,048,577-byte buffer returns
  `Invalid` from fast and lazy, and `TooLarge` from secure.
  Strict parsing has no `u32` spans and was not given this limit,
  to keep strict compatibility; the secure helper enforces the
  same 1 MiB total for strict inputs.

## F-4 — Forged `LazyHead` could underflow and overread — BUG, FIXED

- Proof by code: `lazy::get_header` computed `buf.len() - hs`
  with `hs = head.headers_start as usize`. A caller-constructed
  head with `hs > buf.len()` would underflow that subtraction
  (panic in debug, wrap in release) and then load 64 bytes at
  `buf.as_ptr().add(hs)`, past the buffer.
- Fix: `get_header` now returns `None` if `hs > he` or
  `he > buf.len()`, before any subtraction or load.
  `has_folded_line` treats an out-of-range head as folded
  (i.e. reject), not as clean. Test:
  `secure::tests::forged_lazy_head_is_safe` — `None`, no panic.

## F-5 — `debug_assert`-only invariants in unsafe helpers — HARDENED

- `Bytes::peek_ahead` added `n` before checking the bound, so a
  large `n` could wrap the pointer in release. Fixed: return
  `None` if `n >= len()` before any `add`. (No in-crate caller
  used it; it is kept as a doc-hidden `_benchable` API, now safe
  for that use.)
- `Bytes::advance`, `Bytes::slice_skip`, `Bytes::set_cursor`,
  `scan::write_header`, and the uninit-header shrink in `lib.rs`
  used `debug_assert` only, which vanishes in release. All in-crate
  callers were checked first: every `write_header` call site in
  `headers.rs` (3 sites) checks `count >= dst_len` before calling,
  and every `advance` call site in `lib.rs` advances only by an
  amount already proven <= remaining length. The asserts were
  changed to release `assert!` anyway, so a future caller bug
  panics instead of writing past an array or building an overlong
  slice. This is defence in depth, not a fix for a reachable bug
  in the current callers.

## F-6 — Dead AVX512 parser in `fast.rs` — REMOVED

- `avx512_parse_request` (~200 lines, with its own AVX loads) was
  never called: `fast::parse_request` routes to `fast2` on AVX512
  machines and to `scalar_parse_request` otherwise. Dead unsafe
  code is attack surface with no benefit, so it was deleted.
  Speed is unaffected by construction (it was not on any path);
  the fast warm bench after removal is reported below.

## Not a bug — strict UTF-8 via `from_utf8_unchecked`

- Checked site by site. Method: `scan_method` only returns a span
  of token bytes (ASCII), or a literal (`GET`, `POST`, …).
  Path: `scan_uri` reports `has_high`; when true, the code uses
  checked `from_utf8` and returns `Token` on failure, and only
  uses unchecked when no high byte was seen (so all bytes are
  ASCII URI tokens). Reason: scalar prefix and `scan_value`
  paths set `has_high` from bytes >= 0x80 and return `""` when
  set; unchecked is used only when `has_high` is false.
  Header names: `scan_name` / token mask only return token bytes.
  No unchecked conversion was found on unvalidated bytes.

## Not a bug — AVX tail loads

- AVX512 (fast/lazy): a block is loaded only when 64 bytes remain
  (`bp + 64 <= total`) or at the tail `total - 64` when
  `total >= 64`; the tail load ends exactly at `total`.
  AVX2 (strict, 32-byte blocks): same rule with 32, and
  `scan_*` only enter the AVX branch when `total >= 32`, with
  `block_ptr = total - 32` in the tail case. No masked load that
  could fault at a page boundary is used. Step-61 lazy blocks
  obey the same rule: non-final blocks are in bounds, the final
  block is the tail, and overlap bytes are masked out, never
  reported twice.

## Not a bug — integer overflow in `pos + 64` / `pos + 1`

- In fast/lazy, `pos` is always `< total <= 1_048_576` after the
  entry limit, so `pos + 64` and `pos + 1` cannot overflow `usize`.
  In strict code, `pos` is always `< buf.len()` at each `pos + 1`
  / `pos + 2` site (each is guarded by a `pos >= len` / `pos + 1
  >= len` check returning `Partial` first), and `scan_*` use
  `total - p` only when `p < total`. No checked-arithmetic change
  was needed beyond the fast/lazy entry limit.

## Smuggling suite — what strict rejects, what the helper adds

All cases below were run against strict and against
`secure_parse_request` (tests in `src/secure.rs`, plus the
differential bin `bench/src/bin/sec_diff.rs`):

| Input | Strict (default) | Secure helper |
|---|---|---|
| `Content-Length` + `Transfer-Encoding` | Accepts (parses both) | Rejects: `ContentLengthAndTransferEncoding` |
| Duplicate `Content-Length`, same or different value | Accepts | Rejects: `DuplicateContentLength` |
| Duplicate `Transfer-Encoding` | Accepts | Rejects: `DuplicateTransferEncoding` |
| Duplicate `Host` | Accepts | Rejects: `DuplicateHost` |
| `Transfer-Encoding : chunked` (space before `:`) | Rejects: `HeaderName` | Rejects (via strict) |
| `Transfer-Encoding\t: chunked` | Rejects: `HeaderName` | Rejects (via strict) |
| `Transfer-Encoding\x0b:` / `\x0c:` (VT/FF in name) | Rejects: `HeaderName` (not a token) | Rejects (via strict) |
| `Transfer_Encoding: chunked`, `Content_Length: 5` | Accepts as a different name | Rejects: `ObscuredSecurityHeader` |
| `Content-Length: +5`, `-5`, `5 5`, `5,5`, empty, u64 overflow | Accepts as a value (strict does not interpret CL) | Rejects: `MalformedContentLength` |
| Space/tab fold at a line start | Rejects: `HeaderName` | Rejects (via strict) |
| Bare CR (`\r` not followed by `\n`) | Rejects: `NewLine`/`HeaderValue`/`Status` | Rejects (via strict) |
| NUL in a header name or value | Rejects: `HeaderName`/`HeaderValue` | Rejects (via strict) |
| LF-only line ends | Accepts, as the strict API does | Accepts — caller must enforce CRLF-only if its downstream requires it (see SECURITY.md) |
| Chunk extension with control bytes, e.g. `5; \x01\r\n` | Accepts, as the strict API does | Accepts — caller must not trust extension bytes (see SECURITY.md) |

## Fuzzing, differential, truncation — actual numbers

- cargo-fuzz, upstream targets, `--sanitizer=none`, 20 s each
  (ASAN mode failed to build on this nightly/cargo-fuzz pair with
  a removed `-Zsanitizer` flag, not with a parser error; the
  no-sanitizer run is therefore reported as such, not as ASAN):
  `parse_request` 12,951,703 runs, `parse_response` 9,646,293,
  `parse_headers` 12,008,048, `parse_chunk_size` 11,535,760.
  Total 46,141,804 runs, 0 crashes, 0 panics reported.
- Differential strict vs reference
  (`bench/src/bin/sec_diff.rs`): 431 truncations of the 430-byte
  430-byte input, 0 mismatches; 16 hand smuggling/edge cases,
  0 mismatches. Fast vs strict on 3 valid inputs: same method,
  path, and header count.
- Truncation at every byte: the same 431 truncations also ran
  fast, lazy, and secure parsers with no panic and no returned
  position beyond the input length.

## Speed after fixes

No speed claim is made here: fixes were accepted on correctness,
and their cost was within noise in same-session checks. Do not
compare figures across sessions.

- Strict tests after all fixes: 93 lib + 263 uri = 356 passed,
  plus 11 new secure tests = 104 lib tests passed in total.

## What was NOT changed, deliberately

- Strict semantics were not tightened
  silently. Every stricter rule lives in `secure.rs`, a separate
  module with its own error type and documented limits.
- Chunk-extension acceptance and LF-only acceptance were not
  changed, because changing them would break
  compatibility without fixing the downstream's responsibility.
  Both are pinned by tests and documented in SECURITY.md.
- No test server was built, sent, or attached in this round.

## Fast-secure round — critic loop (2026-10-25 night)

Critic definition used here: an independent read-only review
pass over fast2/lazy/fast-secure, plus differential/fuzz/
property checks, not self-approval. A documented known
smuggling/desync bug counts as an error for this loop,
unless it is explicitly out of scope (TLS, body decoding,
etc., named in SECURITY.md as downstream responsibilities).

### Critic round 1 — 1 FAIL, fixed

- FAIL (low, narrow, not an acceptance bug): trailing
  colon-less line on the AVX path. Proof input, padded to
  >=64 bytes so the AVX path runs:
  `GET / HTTP/1.1\r\nHost: aaaa...example\r\nbadline\r\n\r\n`
  Expected scalar verdict: Invalid (name loop hits CR
  <=32). Actual AVX verdict before fix: Incomplete (colon
  search scanned blocks for a colon and, when none was
  found before end of buffer, returned Incomplete).
  Impact: platform-dependent verdict (Invalid on scalar /
  non-AVX, Incomplete on AVX) and a caller holding a
  complete, blank-terminated buffer would wait/timeout
  instead of rejecting. Nothing was parsed as a header.
- Fix: fast2 colon search now checks the first CR/LF in
  each block: if a line end comes before the first colon,
  return Invalid now; if neither colon nor line end is
  found in a block, advance; if the buffer ends with
  neither, return Incomplete (a truncated name, correct).
  Test: `fast_secure_tests::tight_rejects_trailing_colonless_avx`
  (padded trailing case => Invalid in both paths,
  truncated name with no colon and no line end =>
  Incomplete in both paths).
- Round 1's full report was truncated in delivery (the
  critic's final message stopped mid-sentence after item
  1), so items 2-7 from round 1 are NOT claimed as passed
  on that evidence. They were re-checked in round 2 with
  a short-report format (see below), and by the author's
  own differential/property/fuzz checks in this round.

### Author's own checks in this round (not critic claims)

- Differential strict vs reference:
  431 truncations of the 430-byte input + 16 hand
  smuggling/edge cases, 0 mismatches (bench bin
  `sec_diff.rs`, re-run in this round).
- Property tests (in-crate, permanent): lazy parse_head
  vs scalar reference on all truncations of 4 bases,
  20,000 deterministic random requests, and blank
  positions at headers_start + 61*k + offset for
  k=0..3, offset 0..63 (block boundaries + tail block),
  0 mismatches.
- Fuzz in this round (cargo-fuzz, upstream targets,
  sanitizer=none, as before; ASAN could not build on
  this nightly/cargo-fuzz pair, reported as such, not
  ASAN): parse_request 1,836,759 runs, parse_response
  1,249,792, parse_headers 1,462,774, parse_chunk_size
  1,799,688 — total 6,349,013 runs, 0 crashes.
- NOT claimed as done: continuous fuzzing, Kani, HTTP
  Garden, Miri, AVX2/NEON dispatch, or a fast response
  parser. The response validator in fast-secure validates
  a header list; it is not a response parser, and it is
  not claimed as one.

### Performance A/B (same session, authoritative)

Bench: warmup 1M + fixed 10M, 430-byte input,
Same-session comparison is authoritative; cross-session figures are
not comparable, because VM speed varies between sessions.

The secure pass adds a second framing scan over the headers (Host
check, duplicate and framing rules); that cost is inherent to the
second pass, not hidden. The syntax-only pass stays the trusted hot
path, and the secure pass is syntax plus framing validation with
metadata returned. Scalar validation over all values was rejected
in favour of the SIMD pass.

### Critic round 2 — ZERO ERRORS

Independent read-only critic, short-report format, checked
with code reads plus the passing in-crate tests:

- Round-1 fix: PASS — padded trailing colon-less input
  (75 bytes) returns Invalid on both AVX and scalar,
  truncated name with no colon and no line end stays
  Incomplete, confirmed by
  `tight_rejects_trailing_colonless_avx`.
- Lazy parse_head blank vs scalar: PASS — immediate
  CRLF blank, LF blank, mixed CRLF-then-LF blank, and
  block-boundary pads k=0..3, offset 0..63 all match
  scalar for headers_end and consumed.
- Lazy get_header: PASS — Content-CR-Length does not
  match Content-Length, colon search bounded by line
  end, CR-alone Host value returns "a", space-before-
  colon returns None raw but Err from checked.
- Fast-secure: PASS — duplicate CL/TE, CL+TE, duplicate
  Host, MissingHost only for HTTP/1.1, TE rejected for
  gzip / chunked,identity / HTTP/1.0 while exact chunked
  passes, underscore in any name, Host rejecting @ / /
  double port / bad port while accepting [::1]:8080 and
  trailing dot, absolute-form mismatch, metadata
  returned, response validator with no Host requirement.
- Header limit on consumed n: PASS — 2 MB body with
  500-byte headers returns Complete with consumed
  header length, 70,000-byte terminated header block
  returns TooLarge not Partial.
- Build: PASS — AVX gated to x86_64, from_le_bytes,
  lazy AVX helpers target_feature avx512f+bw, MSRV
  1.89, has_avx512 requires both f and bw, masked loads
  only mask bytes inside the buffer.
- Panic/unwrap/forged spans/overflow/O(n^2): PASS —
  non-test unwraps only 8-byte slices after length
  checks, secure validator uses checked span arithmetic,
  lazy guards forged heads, CL uses checked arithmetic,
  header searches are single-pass and line-bounded.

Final critic result: ZERO ERRORS. No continuous
fuzzing, Kani, or HTTP Garden is claimed by the critic
or by this audit; those remain future work, named in
SECURITY.md as out of scope, not as done.

## New critic round — 6 fixes + cleanup (2026-10-25 night, before critic)

### Fixes, with proof inputs
- **Lazy blank desync (is_last carry):** old AVX code missed a blank at bp = headers_start+61 when remaining was exactly 64 bytes, because the prev-LF carry was only in the non-last branch, and returned the second pipelined request's blank (140) instead of the first (78). Proof: regression test `pipelined_blank_at_last_block_boundary` FAILS on old code (left 140, right 78) and PASSES on fixed code. Fix: carry runs whenever actual_bp == bp && bp > headers_start, even when is_last == true. Also added pipelined variants for k=1,2.
- **Request-target form (secure only):** '*' only OPTIONS, authority only CONNECT, '//' rejected, 'http:/' and 'http:' rejected, fragment '#' rejected, absolute-form validated even without Host (HTTP/1.0 userinfo case), CONNECT with origin/absolute rejected. Valid forms tested: origin, absolute, OPTIONS *, CONNECT authority (including [::1]:443).
- **Header names (secure only):** tchar AND NOT '_' (when strict). Rejected: 'Content-Length;foo', 'Transfer-Encoding(x)', 'Host/x', high-byte names. When strict_no_underscores=false, custom 'X_Foo' passes but normalised security headers still rejected.
- **Bare LF (secure only):** FastSecureConfig.strict_crlf, default true, rejects bare LF/CR in request line and header lines (BareLineEnding), opt-out explicit. First implementation scanned all n bytes and was far costlier than the replacement. Replaced with a span-based terminator check (leading lines, request-line terminator, each header terminator, blank line), because syntax already rejects bare CR inside names/values/paths. Invariant documented in code: if syntax ever allows bare CR inside a value, this check must be revisited.
- **Response version/status:** validate_fast_response_headers now takes (version, status: Option<u16>). TE in HTTP/1.0 responses rejected (was passing with hardcoded 1), CL/TE in 1xx/204 rejected when status known (UnexpectedBody), skipped only when status is None and documented as caller responsibility. CONNECT with CL/TE rejected in secure request mode.
- **TE list duplicate:** 'chunked, chunked' with allow_te_list=true now rejected (chunked must appear exactly once, as last token).

### Cleanup / simplification (before critic, no check weakened)
- Before: fast.rs 772 lines, fast2.rs 281 lines, lazy.rs 532 lines (total 1585). After: fast.rs 782 lines, fast2.rs 272 lines, lazy.rs 529 lines (total 1583). Net -2 lines, but the real simplification is structural, not line count: method parsing, previously copied in scalar, tight, and lazy (and previously diverged: tight lacked the tail check), is now one #[inline(always)] method_len helper in fast.rs used by all three; port parsing in host_valid, previously copied in bracket and non-bracket branches, is now one parse_port helper; span bounds checks, previously copied in target/CONNECT/Host, are now one span_bytes helper; fast2 SIMD name/value range validation, previously two copied 64-byte loops, is now one validate_span_range_avx512 target_feature function; the one fast/lazy compiler warning (unused 'headers label in fast2) is removed. Test reference scalar_head in lazy tests keeps its own method copy deliberately, with a comment explaining why: sharing method_len would make SIMD vs scalar tests circular.
- Strict API untouched, all comments kept (including SAFETY), secure checks unchanged by cleanup (tests 128 lib + 263 uri pass before and after cleanup).

### Performance items 7a/7b/7c — NOT kept as shipped changes
- **7a MaybeUninit:** reusing `out` instead of defaulting per request saved nothing beyond noise. A MaybeUninit FastRequest would require an API change plus a safety argument that no caller reads beyond count. NOT kept.
- **7b Method u64 SWAR:** the method compare is already negligible against a full parse, so switching cannot save anything material. NOT kept; method_len stays.
- **7c Merging underscore/tchar into first scan:** the framing scan is still needed for duplicates, Host, CL, TE, and target, so merging only the name check would save at most the name portion, not a full pass. NOT claimed as a full pass saved; validate stays as a separate framing scan, documented as such.

## Critic loop — Round 3 fixes (2026-10-25 night)
- Round 3 critic (extra verification) returned NOT zero: 2 Low FAILs. FAIL-1: 304 with CL/TE passed (condition was s<200 || s==204, missing 304, despite RFC 9112 §6.3 listing 1xx, 204, and 304). Fixed: condition now (s<200 || s==204 || s==304), comment and SECURITY/docs wording updated to 1xx/204/304, test mirroring 204 added for both TE and CL. HEAD responses and 2xx CONNECT-tunnel responses remain documented caller responsibilities (validator takes no request method), not part of this FAIL. FAIL-2: forged empty header name passed validation (tchar loop vacuous for nlen==0). Fixed: nlen==0 => MalformedHeaderName at top of per-header loop. Same patch also closes the critic's optional completeness note: forged value control bytes (other than TAB) or 127 now => MalformedHeaderValue (new variant), parser-derived values already pass syntax checks so no valid input regresses. Tests after fixes: 129 lib + 263 uri pass.

## Critic loop — this round, closed
- Round 1: NOT zero, 3 Low FAILs (underscore strip model H_ost/_Host/Host_/Ho_st passing when strict=false; validate_span_range_avx512 no entry bounds check, old infinite-loop/underflow-OOB on forged spans; response validator version>1 not range-checked). Fixes: stripped_eq_security OR-ed with normalized model, entry guard start>end||end>total, version>1 rejected at validate_fast_headers_internal entry for both kinds. Tests: 129 lib + 263 uri.
- Round 2: ZERO ERRORS (independent critic, 129 lib observed).
- Round 3 (extra verification): NOT zero, 2 Low FAILs. FAIL-1: 304+CL/TE passed (rule was s<200||s==204, missing 304 per RFC 9112 §6.3). Fix: (s<200||s==204||s==304), comment/docs updated, tests for TE and CL. FAIL-2: forged empty header name passed (tchar loop vacuous). Fix: nlen==0 => MalformedHeaderName, plus forged value controls/127 => new MalformedHeaderValue variant. HEAD/2xx-CONNECT-tunnel remain documented caller responsibilities (validator takes no request method).
- Round 4: ZERO ERRORS (independent critic, 129 lib + 263 uri observed, independent harness for 304, empty name, value controls, no false positives on TAB/OWS).
- Round 4 doc nit fixed (fast.rs doc 1xx/204/304; SECURITY.md caller list names HEAD/CONNECT-tunnel), then one performance change: the scalar forged-value loop was replaced by the value_control_free SWAR filter (byte<32 via (b|0x1f)==0x1f + has-zero trick, ==127 via xor, scalar authority for flagged chunks and tails <8 bytes, no unsafe/unwrap). Test covers every byte 0..=255 plus TAB-mixed chunks; Round 5 critic independently checked all 256 bytes at all 8 chunk positions (2,104 cases) against the scalar predicate.
- Round 5: ZERO ERRORS (independent critic, 130 lib + 263 uri observed). Loop closed. One cosmetic nit from Round 5 (duplicate "2." in SECURITY.md numbering) fixed afterwards by renumbering only; no code changed.
- Final state after this round's 6 fixes: fast-secure costs more than a syntax-only parse because it does framing validation on top of parsing; the bulk of that cost is the SWAR value check and the tchar/target/response/strict_crlf checks. Cleanup was not measured separately from the security fixes.
