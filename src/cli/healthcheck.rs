//! `lumen healthcheck` command.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

use super::CliResult;
use lumen_tv::config::{ConfigError, DEFAULT_BIND};

/// Synchronous `/readyz` probe for `lumen healthcheck`: no config, secrets,
/// or async runtime needed. Uses `LUMEN_BIND` if set, else the default bind;
/// a wildcard bind is probed via loopback.
pub(super) fn run() -> CliResult {
    let addr: SocketAddr = match std::env::var("LUMEN_BIND") {
        Ok(bind) if !bind.trim().is_empty() => bind
            .parse()
            .map_err(|e| ConfigError::Invalid(format!("LUMEN_BIND: {e}")))?,
        _ => DEFAULT_BIND,
    };
    let probe_addr = if addr.ip().is_unspecified() {
        SocketAddr::new(
            if addr.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            },
            addr.port(),
        )
    } else {
        addr
    };
    let mut stream = TcpStream::connect_timeout(&probe_addr, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf)?;
    let head = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        Ok(())
    } else {
        Err(ConfigError::Invalid(format!(
            "healthcheck: /readyz not ready ({})",
            head.lines().next().unwrap_or("no response")
        ))
        .into())
    }
}
