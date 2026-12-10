use std::io::{Read, Write};
use std::process::{Command, Stdio};

#[test]
fn a_real_native_message_query_reports_unknown_without_a_service_claim() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nrr-browser-native-host"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("launch host");
    let request = br#"{"type":"capabilities-get","protocol":1,"requestId":"integration-1"}"#;
    let mut input = child.stdin.take().expect("host stdin");
    input
        .write_all(&(request.len() as u32).to_ne_bytes())
        .expect("frame length");
    input.write_all(request).expect("frame payload");
    drop(input);

    let mut output = child.stdout.take().expect("host stdout");
    let mut header = [0; 4];
    output.read_exact(&mut header).expect("response length");
    let length = u32::from_ne_bytes(header) as usize;
    assert!(length > 0 && length <= 16 * 1024);
    let mut bytes = vec![0; length];
    output.read_exact(&mut bytes).expect("response payload");
    let response: serde_json::Value = serde_json::from_slice(&bytes).expect("response json");
    assert_eq!(response["hostIdentity"], "unverified");
    assert_eq!(response["service"], "unknown");
    for capability in ["language", "timezone", "webrtc"] {
        assert_eq!(response["capabilities"][capability]["state"], "unknown");
        assert_eq!(
            response["capabilities"][capability]["reason"],
            "service-settings-unavailable"
        );
    }
    assert!(child.wait().expect("host exit").success());
}
