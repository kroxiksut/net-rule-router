//! Fixed synthetic Wintun fixtures only. No traversal of nested packets,
//! fragments, IP options or extension headers.
const SRC6: [u8; 16] = 0x2001_0db8_5252_0012_0000_0000_0000_0002u128.to_be_bytes();
pub(super) const DST6: [u8; 16] = 0x2001_0db8_5252_0002_0000_0000_0000_0055u128.to_be_bytes();
pub(super) const ICE_PEER: [u8; 16] = 0x2001_0db8_5252_0002_0000_0000_0000_0053u128.to_be_bytes();

/// Eight batches of eight markers. Each family has three UDP transaction
/// IDs followed by one TCP SYN (identified by its dedicated source port).
pub(super) fn slot(packet: &[u8], run: &[u8; 11], include_ice: bool) -> Option<u8> {
    if !(40..=100).contains(&packet.len()) {
        return None;
    }
    let (ipv6, protocol, segment) = match packet[0] {
        0x45 if usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len()
            && matches!(packet[6], 0 | 0x40)
            && packet[7] == 0
            && packet[12..20] == [198, 18, 0, 1, 198, 18, 0, 234] =>
        {
            (false, packet[9], &packet[20..])
        }
        0x60 if usize::from(u16::from_be_bytes([packet[4], packet[5]])) == packet.len() - 40
            && packet[8..24] == SRC6
            && (packet[24..40] == DST6 || (include_ice && packet[24..40] == ICE_PEER)) =>
        {
            (true, packet[6], &packet[40..])
        }
        _ => return None,
    };
    if segment.len() < 20 || segment[2..4] != 3478u16.to_be_bytes() {
        return None;
    }
    let port = u16::from_be_bytes([segment[0], segment[1]]);
    // Reserve two UDP batches on the browser peer for the bracketing controls.
    if ipv6 && packet[24..40] == ICE_PEER && !(protocol == 17 && matches!(port, 46246 | 46266)) {
        return None;
    }
    let offset = u8::try_from(port.checked_sub(46240)?).ok()?;
    if offset >= 32 || (offset & 2 != 0) != ipv6 {
        return None;
    }
    let base = offset * 2;
    match protocol {
        17 if offset & 1 == 0
            && segment.len() == 28
            && segment[4..6] == [0, 28]
            && segment[8..16] == [0, 1, 0, 0, 33, 18, 164, 66]
            && segment[16..27] == *run
            && (base..=base + 2).contains(&segment[27]) =>
        {
            Some(segment[27])
        }
        6 if offset & 1 == 1
            && usize::from(segment[12] >> 4) * 4 == segment.len()
            && segment[13] & 0x3f == 2 =>
        {
            Some(base + 1)
        }
        _ => None,
    }
}
