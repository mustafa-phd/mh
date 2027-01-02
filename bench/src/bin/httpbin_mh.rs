//! Ultra-fast, full-parity `marbhttp`-backed `httpbin` HTTP/1.1 server binary.
//!
//! Listens on `BIND` (default `127.0.0.1:8080`).

fn main() -> std::io::Result<()> {
    let cli = bench::httpbin_mh::parse_cli_args(std::env::args().skip(1)).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{e} (use --help)")))?;
    if cli.help {
        println!(
            "Usage: httpbin_mh [OPTIONS]\n\n\
             Environment variables:\n  \
             BIND=<addr:port>       Listen address (default: 127.0.0.1:8080)\n  \
             HTTPBIN_WORKERS=<n>    Worker thread count override (default: CPU count)\n  \
             WORKERS=<n>            Worker thread count fallback (default: CPU count)\n\n\
             Options:\n  \
             --workers <n>          Worker thread count (1..=32, overrides env vars)\n  \
             -h, --help             Print this help message and exit"
        );
        return Ok(());
    }
    bench::httpbin_mh::run_from_env_with_workers(cli.workers)
}
