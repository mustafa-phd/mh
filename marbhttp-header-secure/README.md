# marbhttp-header-secure

Standalone secure HEAD validation for marbhttp-header. Zero runtime
dependencies, MSRV 1.89, `no_std` when the `std` feature is off.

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
- `validate_request_headers(...)` *(deprecated)*: legacy shim forwarding to
  `validate_request_headers_strict` (`trusted = false`) or
  `validate_preparsed_request_headers` (`trusted = true`).
- `validate_response_headers(buf, headers, config, version, status)` and
  `validate_preparsed_response_headers(buf, headers, config, version, status)`:
  fail-closed and preparsed response header validators.
- `ConnectionSignals` (embedded in `SecureMetadata`, `SecureOutcome`, and
  `SecureResponseOutcome`): compact 1-byte bitfield of observed `Connection`
  tokens (`has_keep_alive`, `has_close`, `has_upgrade`), backing
  `should_keep_alive` / `should_keep_alive_request` /
  `should_keep_alive_response` / `should_keep_alive_without_body` and
  `is_protocol_upgrade`.
- `SecureConfig` (`SecureConfig::new()` / `Default::default()` plus
  `const fn with_*` fluent builders) defaults: `max_head` 65536, `max_headers`
  48, `max_name` 256, `max_value` 65536, `strict_no_underscores`
  true, `allow_te_list` false, `strict_crlf` true,
  `max_leading_empty_lines` 1, `max_content_length` 2^63 - 1,
  `allow_any_method` false, `max_target` 65536,
  `allow_browser_target` false. `marbhttp_header::span::parse_request_secure_default`
  scales `max_headers` to the request's capacity N; an explicit
  config's `max_headers` is clamped by N.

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
`_` -stripping models, even in lenient mode), bare line
endings, unexpected body, too many leading empty lines, heads
and names/values over the configured limits. A request with
neither Content-Length nor Transfer-Encoding has an empty
body (RFC 9112 §6.3) and is accepted, for every method; an
empty port in a Host or authority (`example.com:`) is no
port (RFC 3986 port is *DIGIT), except that CONNECT still
requires a non-empty port. It does NOT read,
decode, or validate the body: that is `marbhttp-body-secure`.

## Tests

Tests cover: duplicates, duplicate TE, CL+TE, TE policy, Host rules, obscured
names, tchar, value control, malformed CL/Host, metadata,
response rules, forged version, limits, CONNECT, and the
Connection-header vector (legal tokens like keep-alive pass;
only framing-header nominations are rejected).
