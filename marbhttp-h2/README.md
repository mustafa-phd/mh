# marbhttp-h2

Zero-dependency, `no_std`-capable (`alloc`) HTTP/2 (RFC 9113) & HPACK (RFC 7541)
codec integrated with `marbhttp-header` and `marbhttp-header-secure`.

- `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- Zero third-party runtime dependencies, MSRV 1.89
- Zero-copy frame parser/encoder (`frame`), O(1) indexed HPACK encoder &
  flat-arena decoder (`hpack`), 12-bit 2-symbol static Huffman codec (`huffman`)
- Strict `marbhttp-header-secure`-aligned HTTP/2 header validation & HTTP/1.1
  translation (`validate`), including RFC 3986 `:path` checks, underscore-obscured
  security header rejection, `CONNECT` port enforcement, and RFC 9113 §8.2.3
  `cookie` folding
- Hardened server connection state machine (`conn`) with receive window
  replenishment (`replenish_recv_window`), `CONTINUATION` / Rapid Reset
  (CVE-2023-44487) / control-frame & empty-`DATA` flood guards, and leak-free
  rejected-stream handling
- Cleartext `h2c` prior-knowledge detection and hardened HTTP/1.1 `Upgrade: h2c`
  handling (`h2c`) that rejects body-bearing upgrades (CWE-444) and safely
  translates absolute-form targets without promoting query strings into `:path`

## Quickstart

```rust
use marbhttp_h2::{encode_frame, Frame, H2Config, H2Connection, H2Event, HpackEncoder, CLIENT_PREFACE};

let (mut enc, mut block, mut wire) = (HpackEncoder::default(), Vec::new(), CLIENT_PREFACE.to_vec());
enc.encode_into(
    &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-length", b"5")],
    &mut block,
);
encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &block, pad_len: 0 }, &mut wire).unwrap();
encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: 0 }, &mut wire).unwrap();

let mut conn = H2Connection::new(H2Config::new());
let pos = conn.feed_preface(&wire).unwrap();
let (H2Event::RequestHeaders { stream_id, head, end_stream }, n) = conn.feed_frame(&wire[pos..]).unwrap() else { unreachable!() };
assert_eq!((stream_id, end_stream, head.content_length), (1, false, Some(5)));
let (H2Event::Data { data, end_stream, .. }, _) = conn.feed_frame(&wire[pos + n..]).unwrap() else { unreachable!() };
assert_eq!((data, end_stream), (b"hello".as_slice(), true));
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT License](LICENSE-MIT) at your option.
