//! Container health probe.
//!
//! Distroless images have no shell or HTTP client, so the binary performs its
//! own probe against `/healthz`.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use anyhow::{Context, Result, ensure};

const DEFAULT_URL: &str = "http://127.0.0.1:8080/healthz";
const TIMEOUT: Duration = Duration::from_secs(3);

/// Performs a single HTTP/1.1 GET against the configured probe URL.
pub fn run() -> Result<()> {
    let raw = std::env::var("NEOID_HEALTHCHECK_URL").unwrap_or_else(|_| DEFAULT_URL.to_owned());
    let url = url::Url::parse(&raw).context("invalid NEOID_HEALTHCHECK_URL")?;
    ensure!(url.scheme() == "http", "only http probe URLs are supported");
    let host = url.host_str().context("probe URL has no host")?;
    let port = url
        .port_or_known_default()
        .context("probe URL has no port")?;
    let path = if url.path().is_empty() {
        "/healthz"
    } else {
        url.path()
    };

    let address = (host, port)
        .to_socket_addrs()
        .context("cannot resolve probe host")?
        .next()
        .context("probe host resolved to no addresses")?;

    let mut stream =
        TcpStream::connect_timeout(&address, TIMEOUT).context("cannot connect to the server")?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;

    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .context("cannot send probe request")?;

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .context("cannot read probe response")?;
    let status_line = response.lines().next().unwrap_or_default();
    ensure!(status_line.contains(" 200 "), "unhealthy: {status_line}");
    Ok(())
}
