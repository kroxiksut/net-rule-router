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
