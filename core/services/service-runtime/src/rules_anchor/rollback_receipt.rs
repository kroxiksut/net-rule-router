use super::*;
use nrr_diagnostics::audit::{alert::SecurityAlert, writer::AuditEventLocation};
use nrr_shared::ipc_payloads::CtlActiveRules;
use rusqlite::{params, TransactionBehavior};
use sha2::{Digest, Sha256};

// Kept inside the existing signed, service-owned anchor. Old records have no receipts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct RollbackReceipt {
    raised_file: String,
    raised_seq: u64,
    ack_file: String,
    ack_seq: u64,
    fingerprint: String,
}

fn identities(books: &CtlActiveRules) -> ActiveSet {
    books
        .iter()
        .map(|(principal, book)| {
            (
                principal.clone(),
                ActiveRules {
                    revision: book.revision.clone(),
                    hash: book.hash.clone(),
                },
            )
        })
        .collect()
}

fn fingerprint(set: &ActiveSet) -> Result<String, String> {
    let bytes = serde_json::to_vec(set).map_err(|e| e.to_string())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

impl RulesAnchor {
    pub(crate) fn remember_rollback_ack(
        &self,
        conn: &Mutex<Connection>,
        alert: &SecurityAlert,
        books: &CtlActiveRules,
        ack: &AuditEventLocation,
    ) -> Result<(), String> {
        let mut state = self.lock();
        let db = conn.lock().map_err(|_| "rules database unavailable")?;
        let record = state.record.as_ref().ok_or("rules record unavailable")?;
        let mut next = record.clone();
        let mut acknowledged = db.prepare_cached("SELECT EXISTS(SELECT 1 FROM security_alerts WHERE alert_id=?1 AND state='acknowledged' AND ack_file=?2 AND ack_event_seq=?3)").map_err(|e| e.to_string())?;
        // Only retain receipts that the corresponding acknowledged alert can still use.
        for (id, old) in &record.rollback_receipts {
            if !acknowledged
                .query_row(
                    params![
                        id,
                        old.ack_file,
                        i64::try_from(old.ack_seq).map_err(|e| e.to_string())?
                    ],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(|e| e.to_string())?
            {
                next.rollback_receipts.remove(id);
            }
        }
        if !acknowledged
            .query_row(
                params![
                    alert.alert_id,
                    ack.file_name,
                    i64::try_from(ack.seq).map_err(|e| e.to_string())?
                ],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|e| e.to_string())?
        {
            return Err("acknowledgement changed".into());
        }
        if next.rollback_receipts.len() >= 256
            && !next.rollback_receipts.contains_key(&alert.alert_id)
        {
            return Err("too many open rollback receipts".into());
        }
        next.rollback_receipts.insert(
            alert.alert_id.clone(),
            RollbackReceipt {
                raised_file: alert.raised_file.clone(),
                raised_seq: alert.raised_event_seq,
                ack_file: ack.file_name.clone(),
                ack_seq: ack.seq,
                fingerprint: fingerprint(&identities(books))?,
            },
        );
        let previous = state.record.replace(next);
        if let Err(e) = self.try_write(&mut state) {
            state.record = previous;
            return Err(e);
        }
        Ok(())
    }

    /// Hold the anchor lease and a database transaction across both validation and closure.
    /// This path never writes the anchor or adopts a rule book.
    pub(crate) fn with_verified_rollback<T>(
        &self,
        conn: &Mutex<Connection>,
        alert: &SecurityAlert,
        run: impl FnOnce(&Connection) -> Result<T, String>,
    ) -> Result<T, String> {
        let state = self.lock();
        if state.every_in_flight != 0 || !state.in_flight.is_empty() {
            return Err("rules change in progress".into());
        }
        let bytes = self
            .key_store
            .load_rules_anchor()
            .map_err(|e| e.to_string())?
            .ok_or("rules record unavailable")?;
        let record = AnchorRecord::decode(&bytes, &self.key).ok_or("unverified rules record")?;
        if Some(&record) != state.record.as_ref()
            || record.pending_all
            || !record.pending.is_empty()
        {
            return Err("rules record changed".into());
        }
        let proof = record
            .rollback_receipts
            .get(&alert.alert_id)
            .ok_or("acknowledgement has no fingerprint")?;
        if Some(proof.ack_seq) != alert.ack_event_seq
            || Some(proof.ack_file.as_str()) != alert.ack_file.as_deref()
            || proof.raised_seq != alert.raised_event_seq
            || proof.raised_file != alert.raised_file
        {
            return Err("acknowledgement changed".into());
        }
        let mut db = conn.lock().map_err(|_| "rules database unavailable")?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let current =
            identities(&read_ctl_active_rules(&tx).ok_or("complete current rules unavailable")?);
        if current != record.active || fingerprint(&current)? != proof.fingerprint {
            return Err("rules differ from acknowledgement".into());
        }
        let result = run(&tx)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(result)
    }
}
