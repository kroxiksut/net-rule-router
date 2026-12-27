//! Opt-in lab receipt. The reader never queues packet bytes here and the
//! writer never runs on the Wintun thread. A missing footer invalidates a run.
use std::fs::File;
use std::io::{self, Write};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

pub(super) struct Ingress {
    run: [u8; 11],
    seen: u64,
    sender: Option<SyncSender<u8>>,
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
        // At most one message per bit. Even a stalled writer has room for all 64.
        let (sender, receiver) = mpsc::sync_channel::<u8>(64);
        let writer = thread::Builder::new()
            .name("nrr-lab-markers".into())
            .spawn(move || {
                let mut file = File::create_new(path)?;
                writeln!(file, "ready")?;
                for slot in receiver {
                    writeln!(file, "{slot}")?;
                }
                writeln!(file, "closed")
            })
            .ok()?;
        Some(Self {
            run,
            seen: 0,
            sender: Some(sender),
            writer: Some(writer),
        })
    }

    pub(super) fn observe(&mut self, packet: &[u8]) {
        let Some(slot) = super::markers::slot(packet, &self.run) else {
            return;
        };
        let bit = 1u64 << slot;
        if self.seen & bit == 0 {
            self.seen |= bit;
            if let Some(tx) = &self.sender {
                // With a unique slot and capacity 64 only disconnection is possible.
                // A failed writer leaves no complete receipt.
                let _ = tx.try_send(slot);
            }
        }
    }
}

impl Drop for Ingress {
    fn drop(&mut self) {
        drop(self.sender.take());
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}
