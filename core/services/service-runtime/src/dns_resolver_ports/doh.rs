//! A single RFC 8484 POST over the TCP connection selected by the policy.
//! Each exchange owns its HTTP/2 driver. A retired binding cannot lend an
//! authenticated connection to another interface, query or principal.

use super::ResolveError;
use crate::dns_wire::{DNS_HEADER_LEN, DNS_TCP_MAX_MESSAGE};
use bytes::Bytes;
use http::{header, HeaderMap, Request, StatusCode};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

const MEDIA: &str = "application/dns-message";

fn unavailable() -> ResolveError {
    ResolveError::Unavailable("secondary DNS HTTPS exchange failed".into())
}

fn config() -> Result<Arc<rustls::ClientConfig>, ResolveError> {
    static CONFIG: OnceLock<Option<Arc<rustls::ClientConfig>>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut cfg = crate::site_check::https_head::site_tls_config()?;
            cfg.alpn_protocols = vec![b"h2".to_vec()];
            Some(Arc::new(cfg))
        })
        .clone()
        .ok_or_else(unavailable)
}

pub(super) fn exchange(
    stream: TcpStream,
    name: &'static str,
    query: &[u8],
    deadline: Instant,
    check: impl Fn() -> Result<(), ResolveError>,
) -> Result<Vec<u8>, ResolveError> {
    // Called by synchronous workers. Never nest a runtime or start worker
    // threads. The deadline includes the time already spent connecting.
    if tokio::runtime::Handle::try_current().is_ok()
        || Instant::now() >= deadline
        || !(DNS_HEADER_LEN..=DNS_TCP_MAX_MESSAGE).contains(&query.len())
    {
        return Err(unavailable());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| unavailable())?;
    stream.set_nonblocking(true).map_err(|_| unavailable())?;
    let reply = runtime.block_on(async {
        tokio::time::timeout_at(deadline.into(), post(stream, name, query, deadline, &check))
            .await
            .map_err(|_| unavailable())?
    })?;
    check()?;
    if Instant::now() >= deadline {
        return Err(unavailable());
    }
    Ok(reply)
}

async fn post(
    stream: TcpStream,
    name: &'static str,
    query: &[u8],
    deadline: Instant,
    check: &impl Fn() -> Result<(), ResolveError>,
) -> Result<Vec<u8>, ResolveError> {
    let socket = tokio::net::TcpStream::from_std(stream).map_err(|_| unavailable())?;
    let server = rustls::pki_types::ServerName::try_from(name).map_err(|_| unavailable())?;
    let tls = tokio_rustls::TlsConnector::from(config()?)
        .connect(server, socket)
        .await
        .map_err(|_| unavailable())?;
    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(unavailable());
    }
    let (client, connection) = h2::client::Builder::new()
        .enable_push(false)
        .max_header_list_size(16 * 1024)
        .handshake::<_, Bytes>(tls)
        .await
        .map_err(|_| unavailable())?;
    let _driver = tokio::spawn(connection);
    let mut client = client.ready().await.map_err(|_| unavailable())?;
    let request = Request::post(format!("https://{name}/dns-query"))
        .version(http::Version::HTTP_2)
        .header(header::ACCEPT, MEDIA)
        .header(header::CONTENT_TYPE, MEDIA)
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CONTENT_LENGTH, query.len())
        .body(())
        .map_err(|_| unavailable())?;
    check()?;
    if Instant::now() >= deadline {
        return Err(unavailable());
    }
    let (response, mut body) = client
        .send_request(request, false)
        .map_err(|_| unavailable())?;
    body.send_data(Bytes::copy_from_slice(query), true)
        .map_err(|_| unavailable())?;
    let response = response.await.map_err(|_| unavailable())?;
    let headers = response.headers();
    if response.status() != StatusCode::OK || !valid_headers(headers) {
        return Err(unavailable());
    }
    let declared = headers.get(header::CONTENT_LENGTH).cloned();
    let mut data = response.into_body();
    let mut reply = Vec::new();
    let mut fragments = 0;
    while let Some(chunk) = data.data().await {
        let chunk = chunk.map_err(|_| unavailable())?;
        fragments += 1;
        if fragments > 256 || chunk.len() > DNS_TCP_MAX_MESSAGE - reply.len() {
            return Err(unavailable());
        }
        reply.extend_from_slice(&chunk);
        data.flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| unavailable())?;
    }
    if reply.len() < DNS_HEADER_LEN
        || declared.is_some_and(|v| v.as_bytes() != reply.len().to_string().as_bytes())
        || data.trailers().await.map_err(|_| unavailable())?.is_some()
    {
        return Err(unavailable());
    }
    Ok(reply)
}

fn valid_headers(headers: &HeaderMap) -> bool {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    types
        .next()
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(MEDIA.as_bytes()))
        && types.next().is_none()
        && headers
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .nth(1)
            .is_none()
        && !headers.contains_key(header::CONTENT_ENCODING)
        && !headers.contains_key(header::TRANSFER_ENCODING)
}

/// Feed decoded HTTP/2 fields to the same acceptance check used by the client.
#[cfg(feature = "fuzzing")]
pub fn fuzz_doh_headers(data: &[u8]) {
    if data.len() > 16 * 1024 {
        return;
    }
    let mut headers = HeaderMap::new();
    for line in data.split(|b| *b == b'\n').take(64) {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::from_bytes(&line[..colon]),
            header::HeaderValue::from_bytes(&line[colon + 1..]),
        ) {
            headers.append(name, value);
        }
    }
    let _ = valid_headers(&headers);
}
