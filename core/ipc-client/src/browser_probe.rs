//! Narrow browser-host probe for the Windows service.
//!
//! This verifies the server, not the browser or extension. No caller-supplied
//! operation, principal or URL crosses this boundary.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use nrr_shared::ipc_payloads::ContractNegotiateClientKind;
use serde_json::Value;
use windows::Win32::Foundation::HANDLE;

use crate::protocol::{
    build_contract_negotiate_as, interpret_negotiate_response, NegotiateParse,
    CLIENT_PROTOCOL_VERSION,
};
use crate::transport::{self, PipeIo};
use crate::wire::{read_frame, write_frame};

/// Try only protocol negotiation with the verified SCM service. Returns false
/// on every transport, identity, version or refusal error. This does not prove
/// that a particular browser or extension launched the host.
pub fn negotiate_service() -> bool {
    let handle = match transport::connect() {
        Ok(handle) => handle,
        Err(_) => return false,
    };
    negotiate_connected(handle)
}

// Owns and closes `handle`. Check server identity before constructing any
// writable protocol frame, even in a debug build.
fn negotiate_connected(handle: HANDLE) -> bool {
    let result = if transport::browser_impostor_reason(handle).is_some() {
        false
    } else {
        exchange(handle)
    };
    transport::close_pipe(handle);
    result
}

fn exchange(handle: HANDLE) -> bool {
    let Ok(pipe) = PipeIo::new(handle) else {
        return false;
    };
    let mut io = DeadlineIo {
        inner: pipe,
        deadline: Instant::now() + Duration::from_secs(2),
    };
    let request = build_contract_negotiate_as(
        CLIENT_PROTOCOL_VERSION,
        ContractNegotiateClientKind::BrowserNative,
    );
    if write_frame(&mut io, &request).is_err() {
        return false;
    }
    let response: Value = match read_frame(&mut io) {
        Ok(response) => response,
        Err(_) => return false,
    };
    browser_response_ok(&response)
}

fn browser_response_ok(response: &Value) -> bool {
    response.get("request-id").and_then(Value::as_str) == Some("handshake-1")
        && matches!(
            interpret_negotiate_response(response),
            NegotiateParse::Ok(_)
        )
}

trait SetDeadlineTimeout {
    fn set_remaining(&mut self, remaining: Duration);
}

impl SetDeadlineTimeout for PipeIo {
    fn set_remaining(&mut self, remaining: Duration) {
        self.set_read_timeout(Some(remaining));
    }
}

struct DeadlineIo<T> {
    inner: T,
    deadline: Instant,
}
impl<T: SetDeadlineTimeout> DeadlineIo<T> {
    fn remaining(&mut self) -> io::Result<()> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "browser probe deadline"))?;
        self.inner.set_remaining(remaining);
        Ok(())
    }
}
impl<T: Read + SetDeadlineTimeout> Read for DeadlineIo<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.remaining()?;
        let count = self.inner.read(buf)?;
        self.remaining()?;
        Ok(count)
    }
}
impl<T: Write + SetDeadlineTimeout> Write for DeadlineIo<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.remaining()?;
        let count = self.inner.write(buf)?;
        self.remaining()?;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.inner.flush()?;
        self.remaining()
    }
}

#[cfg(test)]
mod tests {
    #![allow(unsafe_code)]
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{ReadFile, PIPE_ACCESS_DUPLEX};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    #[test]
    fn response_for_another_request_must_not_report_success() {
        let response = serde_json::json!({"ok": true, "request-id": "other", "payload": {
            "server-version": CLIENT_PROTOCOL_VERSION,
            "negotiated-protocol": CLIENT_PROTOCOL_VERSION,
            "session-id": "test"
        }});
        let accepted = browser_response_ok(&response);
        assert!(!accepted, "a response to another request was accepted");
        let mut valid = response;
        valid["request-id"] = "handshake-1".into();
        assert!(browser_response_ok(&valid));
    }

    #[test]
    fn slow_drip_cannot_extend_the_entire_response_deadline() {
        struct Slow {
            bytes: std::io::Cursor<Vec<u8>>,
        }
        impl std::io::Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(15));
                let len = buf.len().min(1);
                std::io::Read::read(&mut self.bytes, &mut buf[..len])
            }
        }
        impl SetDeadlineTimeout for Slow {
            fn set_remaining(&mut self, _: Duration) {}
        }
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &serde_json::json!({})).expect("frame");
        let mut slow = DeadlineIo {
            inner: Slow {
                bytes: std::io::Cursor::new(bytes),
            },
            deadline: Instant::now() + Duration::from_millis(20),
        };
        let result: Result<Value, _> = read_frame(&mut slow);
        assert!(result.is_err(), "slow response exceeded the total deadline");
    }

    #[test]
    fn a_fake_pipe_receives_no_handshake_before_server_identity_check() {
        let name = format!(r"\\.\pipe\nrr-browser-probe-test-{}", std::process::id());
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: this test owns a uniquely named local pipe and closes both
        // ends before returning. The server is this test process, not SCM.
        let server = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert!(!server.is_invalid());
        let client = transport::open_pipe(&wide).expect("test client connects");
        // The client may connect before ConnectNamedPipe; ERROR_PIPE_CONNECTED
        // is the normal result in that case, so check via the actual read.
        let _ = unsafe { ConnectNamedPipe(server, None) };
        assert!(!negotiate_connected(client));
        let mut bytes = [0_u8; 16];
        let mut count = 0_u32;
        let _ = unsafe { ReadFile(server, Some(&mut bytes), Some(&mut count), None) };
        unsafe {
            let _ = CloseHandle(server);
        }
        assert_eq!(count, 0, "the untrusted pipe received protocol bytes");
    }
}
