//! Opt-in lab receipt. The reader never queues packet bytes here and the
//! writer never runs on the Wintun thread. A missing footer invalidates a run.
use std::fs::File;
use std::io::{self, Write};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

use super::markers;

#[derive(Default)]
struct Peer {
    frames: u64,
    seen: u64,
    repeated: u64,
    udp: u64,
    icmp: u64,
    tcp: u64,
    other: u64,
}

impl Peer {
    fn count(&mut self, next_header: u8, slot: Option<u8>) {
        self.frames = self.frames.saturating_add(1);
        let count = match (next_header, slot) {
            (17, Some(id)) => {
                let bit = 1u64 << id;
                if self.seen & bit == 0 {
                    self.seen |= bit;
                    return;
                }
                &mut self.repeated
            }
            (17, None) => &mut self.udp,
            (58, _) => &mut self.icmp,
            (6, _) => &mut self.tcp,
            _ => &mut self.other,
        };
        *count = count.saturating_add(1);
    }

    fn write_to(&self, out: &mut impl Write, label: &str) -> io::Result<()> {
        writeln!(
            out,
            "{label} seen {:016x} repeat {} udp {} icmp {} tcp {} other {}",
            self.seen, self.repeated, self.udp, self.icmp, self.tcp, self.other
        )
    }
}

#[derive(Default)]
struct Totals {
    ice: Peer,
    controls: Peer,
    detailed: bool,
    start: Option<u64>,
    end: Option<u64>,
}

enum Entry {
    Slot(u8),
    Totals(Totals),
}

pub(super) struct Ingress {
    run: [u8; 11],
    seen: u64,
    totals: Option<Totals>,
    sender: Option<SyncSender<Entry>>,
    writer: Option<JoinHandle<io::Result<()>>>,
}

impl Ingress {
    pub(super) fn armed() -> Option<Self> {
        let run: [u8; 11] = std::env::var("NRR_LAB_WINTUN_MARKERS")
            .ok()?
            .as_bytes()
            .try_into()
            .ok()?;
        if !run.iter().all(u8::is_ascii_alphanumeric) {
            return None;
        }
        let path = std::env::current_exe()
            .ok()?
            .with_file_name(format!("nrr-ingress-{}.txt", std::process::id()));
        let totals = match std::env::var("NRR_LAB_WINTUN_ICE").as_deref() {
            Ok("1") => Some(Totals::default()),
            Ok("2") => Some(Totals {
                detailed: true,
                ..Totals::default()
            }),
            _ => None,
        };
        // A stalled writer still has room for 64 distinct slots and one final summary.
        let (sender, receiver) = mpsc::sync_channel(65);
        let writer = thread::Builder::new()
            .name("nrr-lab-markers".into())
            .spawn(move || {
                let mut file = File::create_new(path)?;
                writeln!(file, "ready")?;
                for entry in receiver {
                    match entry {
                        Entry::Slot(slot) => writeln!(file, "{slot}")?,
                        Entry::Totals(t) => {
                            writeln!(file, "ice {} controls {}", t.ice.frames, t.controls.frames)?;
                            if t.detailed {
                                t.ice.write_to(&mut file, "ice6")?;
                                t.controls.write_to(&mut file, "control6")?;
                                if let (Some(start), Some(end)) = (t.start, t.end) {
                                    writeln!(file, "window {start} {end}")?;
                                }
                            }
                        }
                    }
                }
                writeln!(file, "closed")
            })
            .ok()?;
        Some(Self {
            run,
            seen: 0,
            totals,
            sender: Some(sender),
            writer: Some(writer),
        })
    }

    pub(super) fn observe(&mut self, packet: &[u8]) {
        let detailed = self.totals.as_ref().is_some_and(|t| t.detailed);
        let slot = markers::slot(packet, &self.run, detailed);
        // Count any outer IPv6 frame to either fixture, even with no visible UDP header.
        if let Some(t) = &mut self.totals {
            if packet.len() >= 40 && packet[0] >> 4 == 6 {
                if packet[24..40] == markers::ICE_PEER {
                    t.ice.count(packet[6], slot);
                } else if packet[24..40] == markers::DST6 {
                    t.controls.count(packet[6], slot);
                    // A replayed control must never move a measurement boundary.
                    if t.detailed {
                        match slot {
                            Some(22) if t.start.is_none() => t.start = Some(t.ice.frames),
                            Some(44) if t.end.is_none() => t.end = Some(t.ice.frames),
                            _ => {}
                        }
                    }
                }
            }
        }
        let Some(slot) = slot else {
            return;
        };
        let bit = 1u64 << slot;
        if self.seen & bit == 0 {
            self.seen |= bit;
            if let Some(tx) = &self.sender {
                let _ = tx.try_send(Entry::Slot(slot));
            }
        }
    }
}

impl Drop for Ingress {
    fn drop(&mut self) {
        if let Some(tx) = self.sender.take() {
            if let Some(totals) = self.totals.take() {
                let _ = tx.try_send(Entry::Totals(totals));
            }
        }
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}
