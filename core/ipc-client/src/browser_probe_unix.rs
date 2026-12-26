//! Narrow browser negotiation over an already authenticated Linux stream.
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Instant;

use nrr_shared::ipc::IpcOperationName;
use nrr_shared::ipc_payloads::{BrowserPolicyGetResponse, ContractNegotiateClientKind};
use serde_json::Value;

use crate::protocol::{
    build_contract_negotiate_as, build_request_envelope, interpret_negotiate_response,
    NegotiateParse, CLIENT_PROTOCOL_VERSION,
};
use crate::wire::{read_frame, write_frame};

pub(crate) struct DeadlineStream<F> {
    pub(crate) stream: UnixStream,
    pub(crate) deadline: Instant,
    pub(crate) peer_alive: F,
}

impl<F> DeadlineStream<F> {
    pub(crate) fn remaining(&self) -> io::Result<std::time::Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl<F> Read for DeadlineStream<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        let count = self.stream.read(buf)?;
        self.remaining()?;
        Ok(count)
    }
}

impl<F: FnMut() -> bool> Write for DeadlineStream<F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !(self.peer_alive)() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "verified peer exited",
            ));
        }
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        let count = self.stream.write(buf)?;
        self.remaining()?;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.stream.flush()?;
        self.remaining().map(|_| ())
    }
}

/// Negotiate only on the exact connection already verified by the OS port.
pub fn negotiate_verified(
    stream: UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
) -> bool {
    negotiate(&mut DeadlineStream {
        stream,
        deadline,
        peer_alive,
    })
}

fn negotiate(io: &mut DeadlineStream<impl FnMut() -> bool>) -> bool {
    let request = build_contract_negotiate_as(
        CLIENT_PROTOCOL_VERSION,
        ContractNegotiateClientKind::BrowserNative,
    );
    if write_frame(io, &request).is_err() {
        return false;
    }
    let response: Value = match read_frame(io) {
        Ok(value) => value,
        Err(_) => return false,
    };
    if io.remaining().is_err() || !(io.peer_alive)() {
        return false;
    }
    response.get("request-id").and_then(Value::as_str) == Some("handshake-1")
        && matches!(
            interpret_negotiate_response(&response),
            NegotiateParse::Ok(_)
        )
}

pub fn read_secondary_policy_verified(
    stream: UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
) -> Option<BrowserPolicyGetResponse> {
    read_browser_policy_verified(stream, deadline, peer_alive, None)
}

pub fn read_browser_policy_verified(
    stream: UnixStream,
    deadline: Instant,
    peer_alive: impl FnMut() -> bool,
    hostname: Option<&str>,
) -> Option<BrowserPolicyGetResponse> {
    let mut io = DeadlineStream {
        stream,
        deadline,
        peer_alive,
    };
    if !negotiate(&mut io) {
        return None;
    }
    let request_id = "browser-policy-1";
    let payload = serde_json::to_value(nrr_shared::ipc_payloads::BrowserPolicyGetRequest {
        scope: nrr_shared::ipc_payloads::BrowserPolicyQueryScope::Secondary,
        hostname: hostname.map(str::to_owned),
    })
    .ok()?;
    let request = build_request_envelope(IpcOperationName::BrowserPolicyGet, request_id, payload);
    write_frame(&mut io, &request).ok()?;
    let response: Value = read_frame(&mut io).ok()?;
    if !(io.peer_alive)() || response["request-id"] != request_id || response["ok"] != true {
        return None;
    }
    serde_json::from_value(response.get("payload")?.clone()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn response_for_another_request_does_not_report_success() {
        let (client, mut server) = UnixStream::pair().expect("socketpair");
        let peer = std::thread::spawn(move || {
            let _: Value = read_frame(&mut server).expect("read request");
            let reply = serde_json::json!({"ok": true, "request-id": "other", "payload": {
                "server-version": CLIENT_PROTOCOL_VERSION,
                "negotiated-protocol": CLIENT_PROTOCOL_VERSION,
                "session-id": "test"
            }});
            write_frame(&mut server, &reply).expect("write response");
        });
        assert!(!negotiate_verified(
            client,
            Instant::now() + Duration::from_secs(1),
            || true
        ));
        peer.join().expect("peer completed");
    }

    #[test]
    fn exited_verified_peer_receives_no_request_bytes() {
        let (client, mut server) = UnixStream::pair().expect("socketpair");
        assert!(!negotiate_verified(
            client,
            Instant::now() + Duration::from_secs(1),
            || false
        ));
        let mut bytes = Vec::new();
        server.read_to_end(&mut bytes).expect("read closed socket");
        assert!(bytes.is_empty(), "a dead peer received request bytes");
    }

    #[test]
    fn slow_response_does_not_extend_the_total_deadline() {
        let (client, mut server) = UnixStream::pair().expect("socketpair");
        let peer = std::thread::spawn(move || {
            let _: Value = read_frame(&mut server).expect("read request");
            for byte in [0_u8, 0, 0, 2, b'{', b'}'] {
                std::thread::sleep(Duration::from_millis(25));
                if server.write_all(&[byte]).is_err() {
                    break;
                }
            }
        });
        let start = Instant::now();
        assert!(!negotiate_verified(
            client,
            start + Duration::from_millis(80),
            || true
        ));
        assert!(
            start.elapsed() < Duration::from_millis(250),
            "slow response extended the deadline"
        );
        peer.join().expect("peer completed");
    }
}
