//! Ultra-fast, full-parity `marbhttp`-backed `httpbin` HTTP/1.1 server binary.
//!
//! Listens on `BIND` (default `127.0.0.1:8080`).

fn main() -> std::io::Result<()> {
    bench::httpbin_mh::run_from_env()
}
