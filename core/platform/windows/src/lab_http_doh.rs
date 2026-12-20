//! Win11test-only HTTP.sys DoH ingress. OS bindings and DNS-client policy
//! are supplied by the temporary laboratory runner.

#![allow(unsafe_code)]
// SAFETY: HTTP.sys receives fixed-size, aligned memory and synchronous
// response buffers kept alive for each call. Views of returned data are
// checked against the request buffer before being dereferenced.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use nrr_platform_api::dns_redirect::{DnsWireAnswer, LocalDnsHttpsLease};
use nrr_platform_api::error::PlatformError;
use std::{io, mem, slice, thread};
use windows::core::{w, PCSTR, PCWSTR};
use windows::Win32::Foundation::{ERROR_HANDLE_EOF, ERROR_MORE_DATA, HANDLE};
use windows::Win32::Networking::HttpServer::*;
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR, SOCKADDR_IN};

const PREFIX: PCWSTR = w!("https://127.0.0.2:443/");
const DNS_PATH: &str = "/dns-query";
const DNS_MEDIA_TYPE: &[u8] = b"application/dns-message";
const MAX_DNS: usize = 4096;
const MAX_URI: usize = 5500;
const REQUEST_WORDS: usize = 2048;
const HTTP_VERB_GET: HTTP_VERB = HttpVerbGET;
const HTTP_VERB_POST: HTTP_VERB = HttpVerbPOST;
const VERSION: HTTPAPI_VERSION = HTTPAPI_VERSION {
    HttpApiMajorVersion: 2,
    HttpApiMinorVersion: 0,
};

pub(crate) fn attach(
    answer: DnsWireAnswer,
) -> Result<Option<Box<dyn LocalDnsHttpsLease>>, PlatformError> {
    if !std::env::var("COMPUTERNAME").is_ok_and(|name| name.eq_ignore_ascii_case("W11-VB")) {
        return Ok(None);
    }
    let mut lease = HttpLease::open().map_err(platform_io)?;
    let queue = lease.queue;
    lease.worker = Some(
        thread::Builder::new()
            .name("nrr-lab-https-dns".into())
            .spawn(move || serve(HANDLE(queue as *mut _), &answer))
            .map_err(platform_io)?,
    );
    tracing::info!(target: "nrr::dns-resolver", "Win11test local HTTPS DNS ingress is ready");
    Ok(Some(Box::new(lease)))
}

fn platform_io(error: io::Error) -> PlatformError {
    PlatformError::Transient {
        operation: "Win11test HTTP.sys DNS ingress",
        detail: error.to_string(),
    }
}

fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

struct HttpLease {
    queue: usize,
    session: u64,
    group: u64,
    worker: Option<thread::JoinHandle<()>>,
}

impl LocalDnsHttpsLease for HttpLease {}

impl HttpLease {
    fn open() -> io::Result<Self> {
        // SAFETY: all handles below are opened here and closed by this lease.
        unsafe {
            check(HttpInitialize(VERSION, HTTP_INITIALIZE_SERVER, None))?;
            let mut lease = Self {
                queue: 0,
                session: 0,
                group: 0,
                worker: None,
            };
            let mut queue = HANDLE::default();
            check(HttpCreateRequestQueue(
                VERSION,
                PCWSTR::null(),
                None,
                0,
                &mut queue,
            ))?;
            lease.queue = queue.0 as usize;
            check(HttpCreateServerSession(VERSION, &mut lease.session, 0))?;
            check(HttpCreateUrlGroup(lease.session, &mut lease.group, 0))?;
            let binding = HTTP_BINDING_INFO {
                Flags: HTTP_PROPERTY_FLAGS { _bitfield: 1 },
                RequestQueueHandle: queue,
            };
            check(HttpSetUrlGroupProperty(
                lease.group,
                HttpServerBindingProperty,
                std::ptr::from_ref(&binding).cast(),
                mem::size_of_val(&binding) as u32,
            ))?;
            let timeouts = HTTP_TIMEOUT_LIMIT_INFO {
                Flags: HTTP_PROPERTY_FLAGS { _bitfield: 1 },
                EntityBody: 3,
                DrainEntityBody: 3,
                RequestQueue: 6,
                IdleConnection: 15,
                HeaderWait: 3,
                MinSendRate: 150,
            };
            check(HttpSetUrlGroupProperty(
                lease.group,
                HttpServerTimeoutsProperty,
                std::ptr::from_ref(&timeouts).cast(),
                mem::size_of_val(&timeouts) as u32,
            ))?;
            let queue_length = 16u32;
            check(HttpSetRequestQueueProperty(
                queue,
                HttpServerQueueLengthProperty,
                std::ptr::from_ref(&queue_length).cast(),
                mem::size_of_val(&queue_length) as u32,
                0,
                None,
            ))?;
            check(HttpAddUrlToUrlGroup(lease.group, PREFIX, 0, 0))?;
            Ok(lease)
        }
    }
}

impl Drop for HttpLease {
    fn drop(&mut self) {
        let queue = HANDLE(self.queue as *mut _);
        // SAFETY: this is the lease's queue and shutdown cancels the worker's
        // outstanding receive. The handle is closed only after the join.
        unsafe {
            if self.queue != 0 {
                let _ = HttpShutdownRequestQueue(queue);
            }
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
            if self.group != 0 {
                let _ = HttpCloseUrlGroup(self.group);
            }
            if self.session != 0 {
                let _ = HttpCloseServerSession(self.session);
            }
            if self.queue != 0 {
                let _ = HttpCloseRequestQueue(queue);
            }
            let _ = HttpTerminate(HTTP_INITIALIZE_SERVER, None);
        }
    }
}

fn serve(queue: HANDLE, answer: &DnsWireAnswer) {
    let mut buffer = [0u64; REQUEST_WORDS];
    loop {
        buffer.fill(0);
        let ptr = buffer.as_mut_ptr().cast::<HTTP_REQUEST_V2>();
        let mut received = 0;
        // SAFETY: the aligned request buffer stays live for the synchronous
        // operation. On success it contains a filled HTTP_REQUEST_V2.
        let result = unsafe {
            HttpReceiveHttpRequest(
                queue,
                0,
                HTTP_RECEIVE_HTTP_REQUEST_FLAGS(0),
                ptr,
                mem::size_of_val(&buffer) as u32,
                Some(&mut received),
                None,
            )
        };
        if result == ERROR_MORE_DATA.0 {
            // SAFETY: HTTP.sys returns the request ID even for a short buffer.
            let id = unsafe { (*ptr).Base.RequestId };
            if id == 0 {
                return;
            }
            // SAFETY: ID belongs to this live queue. Oversize heads are not retried.
            unsafe { HttpCancelHttpRequest(queue, id, None) };
            continue;
        }
        if result != 0 {
            tracing::debug!(target: "nrr::dns-resolver", result, "HTTP.sys DNS receive loop stopped");
            return;
        }
        let view = RequestBuffer {
            start: buffer.as_ptr().addr(),
            end: buffer.as_ptr().addr() + mem::size_of_val(&buffer),
        };
        // SAFETY: successfully filled by HTTP.sys and borrowed until next iteration.
        let request = unsafe { &(*ptr).Base };
        let query = read_query(queue, request, view);
        let reply = query.as_deref().and_then(|query| answer(query));
        if let Some(reply) = reply {
            tracing::debug!(target: "nrr::dns-resolver", "Win11test HTTPS request reached the DNS wire handler");
            send(queue, request.RequestId, 200, reply);
        } else {
            send(
                queue,
                request.RequestId,
                if query.is_some() { 503 } else { 400 },
                Vec::new(),
            );
        }
    }
}

#[derive(Clone, Copy)]
struct RequestBuffer {
    start: usize,
    end: usize,
}

impl RequestBuffer {
    fn owns<T>(&self, ptr: *const T, count: usize) -> bool {
        ptr.addr() >= self.start
            && ptr.is_aligned()
            && count
                .checked_mul(mem::size_of::<T>())
                .and_then(|bytes| ptr.addr().checked_add(bytes))
                .is_some_and(|end| end <= self.end)
    }

    fn url(&self, ptr: PCWSTR, bytes: u16) -> Option<String> {
        let bytes = usize::from(bytes);
        let len = bytes / 2;
        if bytes % 2 != 0 || len > MAX_URI || !self.owns(ptr.0, len) {
            return None;
        }
        // SAFETY: the UTF-16 view is inside the live initialized request buffer.
        String::from_utf16(unsafe { slice::from_raw_parts(ptr.0, len) }).ok()
    }

    fn ipv4(&self, ptr: *const SOCKADDR) -> Option<[u8; 4]> {
        let ptr = ptr.cast::<SOCKADDR_IN>();
        if !self.owns(ptr, 1) {
            return None;
        }
        // SAFETY: address storage is inside the request buffer. AF_INET defines
        // the IPv4 representation of the union.
        let address = unsafe { ptr.read() };
        if address.sin_family != AF_INET {
            return None;
        }
        Some(unsafe { address.sin_addr.S_un.S_addr.to_ne_bytes() })
    }
}

fn read_query(queue: HANDLE, request: &HTTP_REQUEST_V1, view: RequestBuffer) -> Option<Vec<u8>> {
    if view.ipv4(request.Address.pLocalAddress)? != [127, 0, 0, 2]
        || view.ipv4(request.Address.pRemoteAddress)?[0] != 127
        || request.pSslInfo.is_null()
        || view.url(request.CookedUrl.pAbsPath, request.CookedUrl.AbsPathLength)? != DNS_PATH
    {
        return None;
    }
    match request.Verb {
        HTTP_VERB_GET => {
            if request.Flags & HTTP_REQUEST_FLAG_MORE_ENTITY_BODY_EXISTS != 0 {
                return None;
            }
            let query = view.url(
                request.CookedUrl.pQueryString,
                request.CookedUrl.QueryStringLength,
            )?;
            decode_get(&query)
        }
        HTTP_VERB_POST => {
            let content_type = &request.Headers.KnownHeaders[HttpHeaderContentType.0 as usize];
            let length = usize::from(content_type.RawValueLength);
            if length != DNS_MEDIA_TYPE.len() || !view.owns(content_type.pRawValue.0, length) {
                return None;
            }
            // SAFETY: the header slice is within the live request buffer.
            if !unsafe { slice::from_raw_parts(content_type.pRawValue.0, length) }
                .eq_ignore_ascii_case(DNS_MEDIA_TYPE)
            {
                return None;
            }
            read_body(queue, request.RequestId)
        }
        _ => None,
    }
}

fn decode_get(query: &str) -> Option<Vec<u8>> {
    let encoded = query.strip_prefix("?dns=")?;
    if encoded.len() > (MAX_DNS * 4).div_ceil(3) {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    (12..=MAX_DNS).contains(&bytes.len()).then_some(bytes)
}

fn read_body(queue: HANDLE, id: u64) -> Option<Vec<u8>> {
    let mut bytes = vec![0u8; MAX_DNS + 1];
    let mut read = 0;
    // SAFETY: this synchronous call uses a bounded buffer. The URL group's
    // entity-body timeout bounds clients that do not send a complete request.
    let status = unsafe {
        HttpReceiveRequestEntityBody(
            queue,
            id,
            HTTP_RECEIVE_REQUEST_ENTITY_BODY_FLAG_FILL_BUFFER,
            bytes.as_mut_ptr().cast(),
            bytes.len() as u32,
            Some(&mut read),
            None,
        )
    };
    if (status != 0 && status != ERROR_HANDLE_EOF.0) || !(12..=MAX_DNS).contains(&(read as usize)) {
        return None;
    }
    bytes.truncate(read as usize);
    Some(bytes)
}

fn send(queue: HANDLE, id: u64, status: u16, mut bytes: Vec<u8>) {
    let reason: &[u8] = match status {
        200 => b"OK",
        400 => b"Bad Request",
        _ => b"Service Unavailable",
    };
    let mut response = HTTP_RESPONSE_V2::default();
    response.Base.Version = HTTP_VERSION {
        MajorVersion: 1,
        MinorVersion: 1,
    };
    response.Base.StatusCode = status;
    response.Base.pReason = PCSTR(reason.as_ptr());
    response.Base.ReasonLength = reason.len() as u16;
    let mut chunk = HTTP_DATA_CHUNK {
        DataChunkType: HttpDataChunkFromMemory,
        Anonymous: HTTP_DATA_CHUNK_0 {
            FromMemory: HTTP_DATA_CHUNK_0_3 {
                pBuffer: bytes.as_mut_ptr().cast(),
                BufferLength: bytes.len() as u32,
            },
        },
    };
    if status == 200 {
        response.Base.Headers.KnownHeaders[HttpHeaderContentType.0 as usize] = HTTP_KNOWN_HEADER {
            RawValueLength: DNS_MEDIA_TYPE.len() as u16,
            pRawValue: PCSTR(DNS_MEDIA_TYPE.as_ptr()),
        };
        response.Base.Headers.KnownHeaders[HttpHeaderCacheControl.0 as usize] = HTTP_KNOWN_HEADER {
            RawValueLength: 8,
            pRawValue: PCSTR(b"no-store".as_ptr()),
        };
        response.Base.pEntityChunks = &mut chunk;
        response.Base.EntityChunkCount = 1;
    }
    // SAFETY: response, chunk, and backing byte buffers all live until the
    // synchronous send returns. No response cache is installed.
    let mut sent = 0;
    let result = unsafe {
        HttpSendHttpResponse(
            queue,
            id,
            HTTP_SEND_RESPONSE_FLAG_DISCONNECT,
            &response,
            None,
            Some(&mut sent),
            None,
            0,
            None,
            None,
        )
    };
    if result != 0 {
        tracing::debug!(target: "nrr::dns-resolver", result, "HTTP.sys DNS response send failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_or_oversized_get_never_reaches_the_dns_handler() {
        assert!(decode_get("?dns=AAAAAAAAAAAAAAAA").is_some());
        assert!(decode_get("?dns=AAAA").is_none());
        assert!(decode_get("?dns=AAAAAAAAAAAAAAAA&dns=AAAA").is_none());
        assert!(decode_get(&format!("?dns={}", "A".repeat(5500))).is_none());
    }
}
