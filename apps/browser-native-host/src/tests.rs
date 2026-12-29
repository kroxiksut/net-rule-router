use super::{
    classify_probe, serve, serve_with_probe, with_deadline, BrowserServiceStatus, CapabilityState,
    MAX_FRAME,
};
use std::io::Cursor;
use std::time::Duration;

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = (payload.len() as u32).to_ne_bytes().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn opening_diagnostics_in_the_parser_has_no_default_launch_and_accepts_no_site_or_command() {
    let input = frame(br#"{"type":"open-diagnostics","protocol":1,"requestId":"open-1"}"#);
    let mut output = Vec::new();
    assert!(serve(&mut Cursor::new(input), &mut output).is_ok());
    let response: serde_json::Value = serde_json::from_slice(&output[4..]).expect("response");
    assert_eq!(response["type"], "open-diagnostics");
    assert_eq!(response["requestId"], "open-1");
    assert_eq!(response["opened"], false);
    for request in [
        br#"{"type":"open-diagnostics","protocol":1,"requestId":"open-2","hostname":"example.test"}"#.as_slice(),
        br#"{"type":"open-diagnostics","protocol":1,"requestId":"open-3","command":"example.test"}"#.as_slice(),
    ] {
        let mut output = Vec::new();
        assert!(serve(&mut Cursor::new(frame(request)), &mut output).is_err());
        assert!(output.is_empty());
    }
}

#[test]
fn a_browser_handshake_reports_only_an_unverified_host_and_unknown_service() {
    let input = frame(br#"{"type":"hello","protocol":1,"requestId":"test-7"}"#);
    let mut output = Vec::new();
    assert!(serve(&mut Cursor::new(input), &mut output).is_ok());
    assert!(output.len() >= 4);
    let response: serde_json::Value = match serde_json::from_slice(&output[4..]) {
        Ok(value) => value,
        Err(error) => panic!("invalid response: {error}"),
    };
    assert_eq!(response["type"], "hello");
    assert_eq!(response["protocol"], 1);
    assert_eq!(response["requestId"], "test-7");
    assert_eq!(
        response["product"],
        nrr_shared::product_identity::PRODUCT_NAME
    );
    assert_eq!(response["service"], "unknown");
    assert_eq!(response["capabilitiesVersion"], 1);
}

#[test]
fn a_replayed_request_id_does_not_get_a_second_response_on_the_same_connection() {
    let message = frame(br#"{"type":"hello","protocol":1,"requestId":"repeat-1"}"#);
    let mut input = message.clone();
    input.extend_from_slice(&message);
    let mut output = Vec::new();
    assert!(serve(&mut Cursor::new(input), &mut output).is_err());
    let response_len =
        u32::from_ne_bytes(output[..4].try_into().expect("response header")) as usize;
    assert_eq!(
        output.len(),
        4 + response_len,
        "replayed request got a response"
    );
}

#[test]
fn a_service_negotiation_is_explicit_and_never_uses_an_origin_as_identity() {
    let input = frame(br#"{"type":"service-negotiate","protocol":1,"requestId":"probe-1"}"#);
    let mut output = Vec::new();
    assert!(serve(&mut Cursor::new(input), &mut output).is_ok());
    let response: serde_json::Value = serde_json::from_slice(&output[4..]).expect("response");
    assert_eq!(response["type"], "service-negotiate");
    assert_eq!(response["service"], "unknown");
}

#[test]
fn hello_does_not_contact_the_service_and_probe_does_not_accept_claimed_origin() {
    let input = frame(br#"{"type":"hello","protocol":1,"requestId":"hello-1"}"#);
    let mut output = Vec::new();
    let mut probes = 0;
    assert!(serve_with_probe(&mut Cursor::new(input), &mut output, || {
        probes += 1;
        BrowserServiceStatus::Negotiated
    })
    .is_ok());
    assert_eq!(probes, 0);

    let forged = frame(br#"{"type":"service-negotiate","protocol":1,"requestId":"p","origin":"chrome-extension://forged/"}"#);
    output.clear();
    assert!(serve_with_probe(&mut Cursor::new(forged), &mut output, || {
        BrowserServiceStatus::Negotiated
    })
    .is_err());
    assert!(output.is_empty());
}

#[test]
fn explicit_probe_reports_only_negotiation_result() {
    let input = frame(br#"{"type":"service-negotiate","protocol":1,"requestId":"probe-2"}"#);
    let mut output = Vec::new();
    assert!(serve_with_probe(&mut Cursor::new(input), &mut output, || {
        BrowserServiceStatus::Negotiated
    })
    .is_ok());
    let response: serde_json::Value = serde_json::from_slice(&output[4..]).expect("response");
    assert_eq!(response["service"], "negotiated");
    assert_eq!(response.as_object().map(|value| value.len()), Some(5));
}

#[test]
fn capability_query_never_claims_unreported_browser_changes_or_trust() {
    let input = frame(br#"{"type":"capabilities-get","protocol":1,"requestId":"cap-1"}"#);
    let mut output = Vec::new();
    let mut probes = 0;
    assert!(serve_with_probe(&mut Cursor::new(input), &mut output, || {
        probes += 1;
        BrowserServiceStatus::Negotiated
    })
    .is_ok());
    assert_eq!(probes, 0, "a capability query must not contact the service");
    let response: serde_json::Value = serde_json::from_slice(&output[4..]).expect("response");
    assert_eq!(response["type"], "capabilities");
    assert_eq!(response["protocol"], 1);
    assert_eq!(response["requestId"], "cap-1");
    assert_eq!(response["hostIdentity"], "unverified");
    assert_eq!(response["service"], "unknown");
    for capability in ["language", "timezone", "webrtc"] {
        assert_eq!(response["capabilities"][capability]["state"], "unknown");
        assert_eq!(
            response["capabilities"][capability]["reason"],
            "service-settings-unavailable"
        );
        assert_eq!(
            response["browserSettings"][capability],
            serde_json::json!({"state": "unknown", "source": "unknown", "inheritance": "unknown"})
        );
    }
    assert_eq!(response["browserSettings"]["version"], 1);
}

#[test]
fn an_absent_endpoint_is_distinguished_from_an_unverifiable_service() {
    for (result, expected) in [
        (Err(std::io::ErrorKind::NotFound.into()), "unavailable"),
        (
            Err(std::io::ErrorKind::ConnectionRefused.into()),
            "unavailable",
        ),
        (Err(std::io::ErrorKind::PermissionDenied.into()), "unknown"),
        (Err(std::io::ErrorKind::TimedOut.into()), "unknown"),
        (Ok(false), "unknown"),
    ] {
        let input = frame(br#"{"type":"service-negotiate","protocol":1,"requestId":"probe-3"}"#);
        let mut output = Vec::new();
        let status = classify_probe(result);
        assert!(serve_with_probe(&mut Cursor::new(input), &mut output, || status).is_ok());
        let response: serde_json::Value = serde_json::from_slice(&output[4..]).expect("response");
        assert_eq!(response["service"], expected);
    }
}

#[test]
fn capability_states_are_explicit_and_unrecognized_values_are_not_supported() {
    for (state, wire) in [
        (CapabilityState::Supported, "supported"),
        (CapabilityState::Applied, "applied"),
        (CapabilityState::Unsupported, "unsupported"),
        (CapabilityState::Unknown, "unknown"),
    ] {
        let encoded = serde_json::to_string(&state).expect("state serializes");
        assert_eq!(encoded, format!("\"{wire}\""));
        assert_eq!(
            serde_json::from_str::<CapabilityState>(&encoded).ok(),
            Some(state)
        );
    }
    assert!(serde_json::from_str::<CapabilityState>("\"new-state\"").is_err());
}

#[test]
fn hostile_or_truncated_frames_never_get_a_success_response() {
    let mut oversized = ((MAX_FRAME + 1) as u32).to_ne_bytes().to_vec();
    oversized.extend_from_slice(b"{}");
    for input in [
        oversized,
        vec![42, 0],
        frame(br#"{"type":"hello","protocol":2,"requestId":"x"}"#),
        frame(br#"{"type":"hello","protocol":1,"requestId":"../../other"}"#),
        frame(br#"{"type":"hello","protocol":1,"requestId":"x","site":"private"}"#),
        frame(br#"{"type":"capabilities-get","protocol":1,"requestId":"x","origin":"chrome-extension://forged/"}"#),
        frame(b"{not-json}"),
    ] {
        let mut output = Vec::new();
        let result = serve(&mut Cursor::new(input), &mut output);
        assert!(result.is_err());
        assert!(output.is_empty());
    }
}

#[test]
fn a_peer_stalling_mid_frame_cannot_keep_the_host_alive_indefinitely() {
    let result = with_deadline(
        || {
            std::thread::sleep(Duration::from_millis(100));
            Ok(())
        },
        Duration::from_millis(1),
    );
    assert_eq!(
        result.err().map(|error| error.kind()),
        Some(std::io::ErrorKind::TimedOut)
    );
}
