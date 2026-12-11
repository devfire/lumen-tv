//! Lumen TV backend CLI entrypoint.
//!
//! Commands: `init`, `doctor`, `healthcheck`, `google` (`link`, `unlink`,
//! `sync`), `cache` (`gc`), `pair` (`approve`, `list`, `revoke`,
//! `set-accounts`), and `serve` (TV API, pairing, image proxy, admin web UI,
//! periodic background sync worker, and cache janitor).

#![forbid(unsafe_code)]

mod cli;

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    match cli::run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lumen failed: {e}");
            ExitCode::FAILURE
        }
    }
}
