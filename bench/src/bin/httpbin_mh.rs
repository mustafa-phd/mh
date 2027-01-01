//! Ultra-fast, full-parity `marbhttp`-backed `httpbin` HTTP/1.1 server binary.
//!
//! Listens on `BIND` (default `127.0.0.1:8080`).

fn main() -> std::io::Result<()> {
    if let Some(arg) = std::env::args().nth(1) {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: httpbin_mh\n\n\
                     Environment variables:\n  \
                     BIND=<addr:port>    Listen address (default: 127.0.0.1:8080)\n  \
                     WORKERS=<n>         Worker thread count (default: CPU count)\n\n\
                     Options:\n  \
                     -h, --help          Print this help message and exit"
                );
                return Ok(());
            }
            other => {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("unknown argument '{other}' (use --help)")));
            }
        }
    }
    bench::httpbin_mh::run_from_env()
}
