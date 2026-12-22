# marbhttp-body-secure

Secure body decoder for marbhttp-header ONLY. Zero runtime
dependencies beyond `marbhttp-body` and `marbhttp-header-secure`,
MSRV 1.89, `no_std` when the `std` feature is off.

## What it is

The Secure analogue of `marbhttp-body`. It takes a
`SecureOutcome` (from `marbhttp-header-secure`) plus the original
buffer and applies ALL secure body checks. Secure logic lives
ONLY here: the chunk syntax loop is shared by dependency on
`marbhttp-body` (one scanner, one verdict), not forked, and
trailer validation is shared with secure head primitives
(tchar table, value control, both underscore-obscured-name
models).

## API

- `framing_from_secure_outcome(outcome)`:
  `NoBody` / `ContentLength(u64)` / `Chunked`. A hand-built
  outcome with both CL and chunked is `FramingConflict`
  (a real secure head outcome can never carry both).
- `framing_from_secure_response(content_length, is_chunked, status)`:
  RFC 9112 section 6.3: 1xx/204/304 are `NoBody` (status
  wins); else `Chunked`, else `ContentLength`, else
  `CloseDelimited`.
- `decode_secure_cl(buf, content_length, config)`: exact
  length, short is `Incomplete`, over `max_body` is
  `BodyTooLarge`.
- `decode_secure_chunked_with(buf, config, f)`: eager secure
  chunked decode; trailers validated at the last chunk.
  The shared chunked overhead guard applies here too
  (`OverheadTooLarge` at 100 KiB overhead with data below a
  quarter of input).
  Precedence is byte order: a chunk-size/extension/
  terminator error beats a trailer error; `BodyTooLarge` at a
  size line beats a trailer error.
- `SecureClDecoder`: zero-copy streaming/pull Content-Length
  decoder (`new`, `step`, `next_frame`, `last_advance`, `remaining`,
  `total_decoded`, `is_done`). Prefer `step()` returning
  `Result<Step<'a>, SecureBodyError>` so every non-fatal arm
  carries `consumed` directly. Enforces `max_body` up front and
  never presents a truncated body as `End`.
- `SecureChunkedDecoder`: zero-copy streaming/pull chunked
  decoder (`new`, `step`, `next_frame`, `last_advance`,
  `total_decoded`, `total_read`, `is_done`), matching
  `marbhttp-body`'s buffer contract while enforcing all
  `SecureBodyConfig` invariants incrementally (strict CRLF,
  16-digit chunk size overflow, `max_body`, `max_extension`,
  `max_trailers`, `max_trailer_line`, `overhead_exceeded`, O(N)
  incremental trailer cursor, and SWAR framing/tchar/control
  trailer validation before returning `Step::End` / `Frame::End`).
- `Step` / `Frame`: re-exported from `marbhttp-body` (`Step` is
  `#[must_use]` with `Data { data, consumed }`,
  `End { trailers, consumed }`, and `Incomplete { consumed }`).
- `SecureBodyConfig::new().with_*()`: `const fn` fluent builders
  (`with_max_body`, `with_max_extension`, `with_strict_crlf`,
  `with_strict_no_underscores`, `with_max_trailers`,
  `with_max_trailer_line`) alongside existing public fields and
  `Default`.
- `validate_trailers(raw, config)`: the shared SWAR-accelerated
  trailer validator. Per line: 8-byte SWAR scan for CRLF, colon,
  and printable ASCII control filtering; colon with non-empty
  name (else `MalformedTrailer`), line/count limits (else
  `MalformedTrailer`), framing names rejected
  (`TrailerFramingHeader`, checked under exact, `_` -> `-`,
  and `_` -stripping models, BEFORE the underscore rule, so
  an obscured framing name is rejected even in lenient mode),
  `_` rejected when strict (`TrailerUnderscore`), every name
  byte tchar (`TrailerMalformedName`, so a continuation line
  fails tchar and obs-fold is rejected, not unfolded), value
  control-free (`TrailerMalformedValue`). Duplicate
  non-framing trailer names are ALLOWED per RFC 9110 section
  7.1.2 (only framing/routing/request-modifier/auth headers
  are forbidden in trailers); a framing trailer is rejected
  at its first occurrence.

## Defaults (`SecureBodyConfig`)

`max_body` 16 MiB, `max_extension` 1024, `strict_crlf` true,
`strict_no_underscores` true, `max_trailers` 64,
`max_trailer_line` 8192, trailer names capped at 256 bytes
(mirroring secure head `max_name`). Nothing is unlimited.

## Eager & Streaming Decoding

Both eager buffered (`decode_secure_cl` /
`decode_secure_chunked_with`) and zero-copy streaming/pull
(`SecureClDecoder` / `SecureChunkedDecoder`) APIs are provided
with identical security verdicts.

## Tests

14 tests: secure CL exact/short/over-limit, trailer CL/TE/Host rejection, obscured framing
rejection under both models and in lenient mode, underscore
strict vs lenient, trailer tchar/value control, trailer
folding rejection, duplicate non-framing trailers allowed,
End-implies-valid trailers, precedence (extension beats
trailer, over-limit beats trailer), chunk overflow and strict
CRLF, framing from outcome and from response status,
lazy trailer error at End only, lazy finish truncated.
