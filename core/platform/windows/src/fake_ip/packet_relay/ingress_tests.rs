use super::{packet_relay, Drained};
use std::process::Command;

const ARM: &str = "NRR_LAB_WINTUN_MARKERS";

fn request(slot: u8) -> Vec<u8> {
    let mut p = vec![0; 68];
    p[0] = 0x60;
    p[4..8].copy_from_slice(&[0, 28, 17, 64]);
    p[8..24].copy_from_slice(&0x2001_0db8_5252_0012_0000_0000_0000_0002u128.to_be_bytes());
    p[24..40].copy_from_slice(&0x2001_0db8_5252_0002_0000_0000_0000_0055u128.to_be_bytes());
    p[40..42].copy_from_slice(&46242u16.to_be_bytes());
    p[42..48].copy_from_slice(&[13, 150, 0, 28, 0, 0]);
    p[48..56].copy_from_slice(&[0, 1, 0, 0, 33, 18, 164, 66]);
    p[56..67].copy_from_slice(b"TestRun0001");
    p[67] = slot;
    p
}

#[test]
fn missing_markers_and_icmp_quotes_must_not_look_like_direct_ingress() {
    let exe = std::env::current_exe().expect("test binary");
    if std::env::var("NRR_LAB_TEST_CHILD").as_deref() != Ok("ingress") {
        let run = Command::new(exe)
            .args([
                "missing_markers_and_icmp_quotes_must_not_look_like_direct_ingress",
                "--nocapture",
            ])
            .env("NRR_LAB_TEST_CHILD", "ingress")
            .env(ARM, "TestRun0001")
            .status()
            .expect("isolated marker test");
        assert!(
            run.success(),
            "ingress evidence failed in the isolated process"
        );
        return;
    }

    let receipt = exe.with_file_name(format!("nrr-ingress-{}.txt", std::process::id()));
    assert!(!receipt.exists());
    let (mut feeder, drain) = packet_relay(2, 1500);
    let mut buf = [0; 1500];
    let mut send = |packet: &[u8]| {
        feeder.push(packet).expect("live relay");
        assert_eq!(drain.drain_into(&mut buf), Drained::Packet(packet.len()));
        assert_eq!(&buf[..packet.len()], packet);
    };
    let mut quoted = vec![0; 48];
    quoted[0] = 0x60;
    quoted[6] = 58;
    quoted.extend_from_slice(&request(5));
    send(&quoted);
    let mut wrong = request(5);
    for pos in [0, 5, 6, 23, 39, 41, 43, 45, 49, 55, 60] {
        wrong[pos] ^= 1;
        send(&wrong);
        wrong[pos] ^= 1;
    }
    for end in 0..wrong.len() {
        send(&wrong[..end]);
    }
    send(&request(4));
    send(&request(4));
    send(&request(7));
    let mut v4 = vec![0; 20];
    v4[0] = 0x45;
    v4[3] = 48;
    v4[9] = 17;
    v4[12..20].copy_from_slice(&[198, 18, 0, 1, 198, 18, 0, 234]);
    v4.extend_from_slice(&request(0)[40..]);
    v4[20..22].copy_from_slice(&46240u16.to_be_bytes());
    send(&v4);
    v4[47] = 1;
    v4[6] = 0x20;
    send(&v4);
    v4[6] = 0x40;
    v4[3] = 40;
    v4[9] = 6;
    v4.truncate(40);
    v4[20..22].copy_from_slice(&46241u16.to_be_bytes());
    v4[32..34].copy_from_slice(&[0x50, 0x02]);
    send(&v4);
    let mut syn = request(4);
    syn.truncate(60);
    syn[5..7].copy_from_slice(&[20, 6]);
    syn[40..42].copy_from_slice(&46243u16.to_be_bytes());
    syn[52..54].copy_from_slice(&[0x50, 0x12]);
    send(&syn);
    syn[40..42].copy_from_slice(&46271u16.to_be_bytes());
    syn[53] = 2;
    send(&syn);
    drop(drain);
    assert!(feeder.push(&request(6)).is_err());
    drop(feeder);
    let read = std::fs::read_to_string(&receipt).expect("missing independent Wintun receipt");
    std::fs::remove_file(receipt).expect("remove test receipt");
    assert_eq!(read, "ready\n4\n0\n3\n63\n6\nclosed\n");
}

#[test]
fn ingress_counts_browser_destination_without_guessing_an_ice_port_or_reading_quotes() {
    let exe = std::env::current_exe().expect("test binary");
    if std::env::var("NRR_LAB_TEST_CHILD").as_deref() != Ok("ice") {
        let run = Command::new(exe)
            .args(["ingress_counts_browser_destination", "--nocapture"])
            .env("NRR_LAB_TEST_CHILD", "ice")
            .env(ARM, "TestRun0001")
            .env("NRR_LAB_WINTUN_ICE", "1")
            .status()
            .expect("isolated receipt");
        assert!(
            run.success(),
            "missing or incorrect IPv6 destination totals"
        );
        return;
    }

    let path = exe.with_file_name(format!("nrr-ingress-{}.txt", std::process::id()));
    assert!(!path.exists());
    let (mut feeder, drain) = packet_relay(2, 1500);
    let mut buf = [0; 1500];
    let mut send = |packet: &[u8]| {
        feeder.push(packet).expect("live relay");
        assert_eq!(drain.drain_into(&mut buf), Drained::Packet(packet.len()));
        assert_eq!(&buf[..packet.len()], packet);
    };
    let mut ice = request(4);
    ice[0] = 0x6a;
    ice[23] = 9;
    ice[39] = 0x53;
    ice[40..42].copy_from_slice(&57028u16.to_be_bytes());
    ice[56..].fill(0xa5);
    for len in 0..40 {
        send(&ice[..len]);
    }
    let mut quote = request(5);
    quote[39] = 0x54;
    quote[6] = 58;
    quote.truncate(48);
    quote.extend_from_slice(&ice);
    quote[5] = 76;
    send(&quote);
    let mut other = ice.clone();
    other[0] = 0x45;
    send(&other);
    other[0] = 0x60;
    other[24] ^= 1;
    send(&other);
    send(&request(4));
    send(&request(4));
    send(&ice);
    send(&ice);
    // Unknown transport and extension headers must still count against absence.
    ice[6] = 44;
    send(&ice);
    drop(feeder);
    let read = std::fs::read_to_string(&path).expect("closed receipt");
    std::fs::remove_file(path).expect("remove test receipt");
    assert_eq!(read, "ready\n4\nice 3 controls 2\nclosed\n");
}

#[test]
fn repeated_markers_and_other_headers_cannot_hide_ice_traffic_on_the_same_peer() {
    let exe = std::env::current_exe().expect("test binary");
    if std::env::var("NRR_LAB_TEST_CHILD").as_deref() != Ok("peers") {
        let run = Command::new(exe)
            .args(["repeated_markers_and_other_headers", "--nocapture"])
            .env("NRR_LAB_TEST_CHILD", "peers")
            .env(ARM, "TestRun0001")
            .env("NRR_LAB_WINTUN_ICE", "2")
            .status()
            .expect("isolated receipt");
        assert!(run.success(), "lost destination or duplicate evidence");
        return;
    }

    let path = exe.with_file_name(format!("nrr-ingress-{}.txt", std::process::id()));
    assert!(!path.exists());
    let (mut feeder, drain) = packet_relay(2, 1500);
    let mut buf = [0; 1500];
    let mut send = |packet: &[u8]| {
        feeder.push(packet).expect("live relay");
        assert_eq!(drain.drain_into(&mut buf), Drained::Packet(packet.len()));
        assert_eq!(&buf[..packet.len()], packet);
    };
    let marker = |slot: u8, port: u16, dst: u8| {
        let mut p = request(slot);
        p[39] = dst;
        p[40..42].copy_from_slice(&port.to_be_bytes());
        p
    };
    for slot in 4..=6 {
        send(&request(slot));
    }
    for slot in 12..=14 {
        send(&marker(slot, 46246, 0x53));
    }
    send(&request(5));
    send(&marker(12, 46246, 0x53));
    let mut foreign = marker(13, 46246, 0x53);
    foreign[56] ^= 1;
    send(&foreign);
    send(&marker(5, 46242, 0x53));
    for (peer, headers) in [(0x55, &[58, 58, 58, 6, 44][..]), (0x53, &[58, 6, 0][..])] {
        for &header in headers {
            let mut other = marker(4, 46242, peer);
            other[6] = header;
            send(&other);
        }
    }
    for slot in 52..=54 {
        send(&marker(slot, 46266, 0x53));
    }
    for slot in 60..=62 {
        send(&marker(slot, 46270, 0x55));
    }
    drop(feeder);
    let read = std::fs::read_to_string(&path).expect("closed receipt");
    std::fs::remove_file(path).expect("remove test receipt");
    assert_eq!(
        read,
        concat!(
            "ready\n4\n5\n6\n12\n13\n14\n52\n53\n54\n60\n61\n62\n",
            "ice 12 controls 12\n",
            "ice6 seen 0070000000007000 repeat 1 udp 2 icmp 1 tcp 1 other 1\n",
            "control6 seen 7000000000000070 repeat 1 udp 0 icmp 3 tcp 1 other 1\n",
            "closed\n"
        )
    );
}

#[test]
fn duplicate_control_cannot_move_a_boundary_past_a_leaking_packet() {
    let exe = std::env::current_exe().expect("test binary");
    if std::env::var("NRR_LAB_TEST_CHILD").as_deref() != Ok("window") {
        let run = Command::new(exe)
            .args(["duplicate_control_cannot_move_a_boundary", "--nocapture"])
            .env("NRR_LAB_TEST_CHILD", "window")
            .env(ARM, "TestRun0001")
            .env("NRR_LAB_WINTUN_ICE", "2")
            .status()
            .expect("isolated receipt");
        assert!(run.success(), "traffic inside the window disappeared");
        return;
    }

    let path = exe.with_file_name(format!("nrr-ingress-{}.txt", std::process::id()));
    assert!(!path.exists());
    let mut start = request(22);
    start[40..42].copy_from_slice(&46250u16.to_be_bytes());
    let mut stop = request(44);
    stop[40..42].copy_from_slice(&46262u16.to_be_bytes());
    let mut foreign = request(4);
    foreign[39] = 0x53;
    foreign[40..42].copy_from_slice(&57028u16.to_be_bytes());
    foreign[56..].fill(0xa5);
    let mut wrong = start.clone();
    wrong[56] ^= 1;
    let (mut feeder, drain) = packet_relay(2, 1500);
    let mut buf = [0; 1500];
    for packet in [
        &wrong, &foreign, &start, &foreign, &start, &stop, &foreign, &stop,
    ] {
        feeder.push(packet).expect("live relay");
        assert_eq!(drain.drain_into(&mut buf), Drained::Packet(packet.len()));
        assert_eq!(&buf[..packet.len()], packet);
    }
    drop(feeder);
    let read = std::fs::read_to_string(&path).expect("closed receipt");
    std::fs::remove_file(path).expect("remove test receipt");
    assert!(read.contains("ice 3 controls 5\n"), "{read}");
    assert!(read.ends_with("window 1 2\nclosed\n"), "{read}");
}
