//! A single RFC 8484 POST over the TCP connection selected by the policy.
//! Each exchange owns its HTTP/2 driver. A retired binding cannot lend an
//! authenticated connection to another interface, query or principal.

use super::ResolveError;
use crate::dns_wire::{DNS_HEADER_LEN, DNS_TCP_MAX_MESSAGE};
use bytes::Bytes;
use http::{header, HeaderMap, Request, StatusCode};
use std::cell::Cell;
use std::io;
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

const MEDIA: &str = "application/dns-message";

fn unavailable(reason: &'static str) -> ResolveError {
    ResolveError::Unavailable(format!("secondary DNS HTTPS {reason}"))
}

fn deadline_error(stage: &'static str) -> ResolveError {
    ResolveError::Unavailable(format!(
        "secondary DNS HTTPS deadline exceeded during {stage}"
    ))
}

fn tls_failure(error: io::Error) -> ResolveError {
    use rustls::CertificateError as Cert;
    // Peer-provided names, certificate contents and TLS error text must not
    // enter the resolver log. Report only a local category or I/O kind.
    let reason = match error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(cert)) => match cert {
            Cert::Expired | Cert::ExpiredContext { .. } => "certificate expired",
            Cert::NotValidYet | Cert::NotValidYetContext { .. } => "certificate not yet valid",
            Cert::UnknownIssuer => "unknown certificate issuer",
            Cert::NotValidForName | Cert::NotValidForNameContext { .. } => {
                "certificate name mismatch"
            }
            _ => "certificate rejected",
        },
        Some(rustls::Error::NoApplicationProtocol) => "no common ALPN protocol",
        Some(rustls::Error::AlertReceived(_)) => "peer TLS alert",
        Some(_) => "TLS protocol error",
        None if error.kind() == io::ErrorKind::UnexpectedEof => "unexpected EOF",
        None => {
            return ResolveError::Unavailable(format!(
                "secondary DNS HTTPS TLS handshake failed (I/O {:?})",
                error.kind()
            ));
        }
    };
    ResolveError::Unavailable(format!(
        "secondary DNS HTTPS TLS handshake failed ({reason})"
    ))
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
        .ok_or_else(|| unavailable("TLS configuration unavailable"))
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
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(unavailable("cannot start a nested runtime"));
    }
    if Instant::now() >= deadline {
        return Err(deadline_error("socket setup"));
    }
    if !(DNS_HEADER_LEN..=DNS_TCP_MAX_MESSAGE).contains(&query.len()) {
        return Err(unavailable("invalid DNS query length"));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| unavailable("runtime initialization failed"))?;
    stream
        .set_nonblocking(true)
        .map_err(|_| unavailable("socket setup failed"))?;
    let reply = runtime.block_on(async {
        let stage = Cell::new("socket setup");
        tokio::time::timeout_at(
            deadline.into(),
            post(stream, name, query, deadline, &check, &stage),
        )
        .await
        .map_err(|_| deadline_error(stage.get()))?
    })?;
    check()?;
    if Instant::now() >= deadline {
        return Err(deadline_error("completion"));
    }
    Ok(reply)
}

async fn post(
    stream: TcpStream,
    name: &'static str,
    query: &[u8],
    deadline: Instant,
    check: &impl Fn() -> Result<(), ResolveError>,
    stage: &Cell<&'static str>,
) -> Result<Vec<u8>, ResolveError> {
    let socket = tokio::net::TcpStream::from_std(stream)
        .map_err(|_| unavailable("socket registration failed"))?;
    let server = rustls::pki_types::ServerName::try_from(name)
        .map_err(|_| unavailable("invalid TLS server name"))?;
    stage.set("TLS handshake");
    let tls = tokio_rustls::TlsConnector::from(config()?)
        .connect(server, socket)
        .await
        .map_err(tls_failure)?;
    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(unavailable("ALPN did not negotiate h2"));
    }
    stage.set("HTTP/2 handshake");
    let (client, connection) = h2::client::Builder::new()
        .enable_push(false)
        .max_header_list_size(16 * 1024)
        .handshake::<_, Bytes>(tls)
        .await
        .map_err(|_| unavailable("HTTP/2 handshake failed"))?;
    let _driver = tokio::spawn(connection);
    stage.set("HTTP/2 stream readiness");
    let mut client = client
        .ready()
        .await
        .map_err(|_| unavailable("HTTP/2 stream unavailable"))?;
    let request = Request::post(format!("https://{name}/dns-query"))
        .version(http::Version::HTTP_2)
        .header(header::ACCEPT, MEDIA)
        .header(header::CONTENT_TYPE, MEDIA)
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CONTENT_LENGTH, query.len())
        .body(())
        .map_err(|_| unavailable("HTTP request construction failed"))?;
    check()?;
    if Instant::now() >= deadline {
        return Err(deadline_error("request preparation"));
    }
    let (response, mut body) = client
        .send_request(request, false)
        .map_err(|_| unavailable("HTTP/2 request headers send failed"))?;
    body.send_data(Bytes::copy_from_slice(query), true)
        .map_err(|_| unavailable("HTTP/2 request body send failed"))?;
    stage.set("response headers");
    let response = response
        .await
        .map_err(|_| unavailable("HTTP/2 response headers read failed"))?;
    let headers = response.headers();
    if response.status() != StatusCode::OK {
        return Err(ResolveError::Unavailable(format!(
            "secondary DNS HTTPS HTTP status {}",
            response.status().as_u16()
        )));
    }
    if !valid_headers(headers) {
        return Err(unavailable("invalid HTTP response headers"));
    }
    let declared = headers.get(header::CONTENT_LENGTH).cloned();
    let mut data = response.into_body();
    let mut reply = Vec::new();
    let mut fragments = 0;
    stage.set("response body");
    while let Some(chunk) = data.data().await {
        let chunk = chunk.map_err(|_| unavailable("HTTP/2 response body read failed"))?;
        fragments += 1;
        if fragments > 256 || chunk.len() > DNS_TCP_MAX_MESSAGE - reply.len() {
            return Err(unavailable("response body exceeds limits"));
        }
        reply.extend_from_slice(&chunk);
        data.flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| unavailable("HTTP/2 flow control failed"))?;
    }
    if reply.len() < DNS_HEADER_LEN {
        return Err(unavailable("response body shorter than DNS header"));
    }
    if declared.is_some_and(|v| v.as_bytes() != reply.len().to_string().as_bytes()) {
        return Err(unavailable("response body length mismatch"));
    }
    stage.set("response trailers");
    if data
        .trailers()
        .await
        .map_err(|_| unavailable("HTTP/2 response trailers read failed"))?
        .is_some()
    {
        return Err(unavailable("unexpected response trailers"));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Shutdown, TcpListener};
    use std::time::Duration;

    #[test]
    fn peer_closing_before_tls_reply_reports_handshake_eof() -> std::io::Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let stream = TcpStream::connect(listener.local_addr()?)?;
        let (peer, _) = listener.accept()?;
        peer.shutdown(Shutdown::Write)?;

        let result = exchange(
            stream,
            "dns.example",
            &[0; DNS_HEADER_LEN],
            Instant::now() + Duration::from_secs(5),
            || Ok(()),
        );
        assert_eq!(
            result,
            Err(ResolveError::Unavailable(
                "secondary DNS HTTPS TLS handshake failed (unexpected EOF)".into()
            ))
        );
        Ok(())
    }
}
