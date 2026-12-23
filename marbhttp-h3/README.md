# `marbhttp-h3`

Zero-external-runtime-dependency, `#![no_std]` (+ `alloc`), `#![forbid(unsafe_code)]` HTTP/3 (RFC 9114), QPACK (RFC 9204), and QUIC packet & encryption-level lifecycle (RFC 9000 / RFC 9001) crate integrated with `marbhttp-header` and `marbhttp-header-secure`.

## Architecture

- **`varint`**: RFC 9000 §16 QUIC variable-length integer (`u64` up to `2^62 - 1`) decoder (standard + minimal-length) and encoder.
- **`quic`**: Full QUIC Long Header (`Initial`, `0-RTT`, `Handshake`, `Retry`, `VersionNegotiation`) and Short Header (`1-RTT`) codecs, `StatelessReset` detector, `CONNECTION_CLOSE` (`0x1c`/`0x1d`) codec, and `QuicLifecycle` state machine (1200B client Initial check, verified-token 3x anti-amplification budget, `h3` ALPN negotiation, `0-RTT` replay guard, key-phase tracking, and connection migration hooks).
- **`frame`**: RFC 9114 HTTP/3 frame header & typed frame codec, `SETTINGS` iterator, unidirectional stream types, and strict rejection of reserved HTTP/2 frame/setting IDs.
- **`qpack` & `huffman`**: Complete 99-entry RFC 9204 Appendix A static table, contiguous flat-arena dynamic table with capacity/blocked-stream bounds, encoder/decoder stream instruction codecs, 12-bit 2-symbol Huffman codec, and zero-per-header-alloc `QpackScratch`.
- **`validate` & `conn`**: End-to-end integration with `marbhttp-header-secure` (`SecureConfig`, CWE-444/CWE-113 smuggling protection), `marbhttp-header` (HTTP/1.1 wire bridge), strict post-trailer and `content-length` / `max_body` enforcement, and leak-free concurrent stream tracking.
- **`transport`**: Zero-dependency `QuicTransport` trait and `H3TransportDriver` adapter with bounded unidirectional stream tracking, fragmented frame/instruction reassembly, and response sending.

## Integrating with `tokio-quiche`

`marbhttp-h3` ships with zero third-party runtime dependencies so it compiles offline and in `#![no_std]` environments. To plug into `tokio-quiche` (or `quiche`) in an online environment with BoringSSL build tools (`cmake`, `clang`, `perl`, `go`):

1. Implement `marbhttp_h3::transport::QuicTransport` for your `tokio-quiche` connection/stream handle.
2. Wrap your `H3Connection` in `H3TransportDriver::new(conn)`.
3. Feed stream reads as `TransportEvent::UniStreamData` / `TransportEvent::BidiStreamData` into `H3TransportDriver::process_event`, and emit responses via `H3TransportDriver::send_response`.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
