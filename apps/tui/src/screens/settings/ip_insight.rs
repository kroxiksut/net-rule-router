//! A personal source choice only. These jobs never perform a lookup.
use nrr_ipc_client::IpcClient;
use nrr_shared::ipc::IpcOperationName as Op;
use nrr_shared::ipc_payloads::IpInsightConsentResponse;
use serde_json::{json, Value};

use super::{jobs, text, Failure, Loadable};
use crate::backend::{Job, Reply};

fn response(
    client: &dyn IpcClient,
    op: Op,
    payload: Value,
) -> Result<IpInsightConsentResponse, Failure> {
    let response: IpInsightConsentResponse =
        serde_json::from_value(jobs::call(client, op, payload)?)
            .map_err(|_| Failure::detail("Invalid source consent response"))?;
    if response.revision.as_ref().is_some_and(|revision| {
        revision.len() != 64
            || !revision
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) || (response.allowed && response.revision.is_none())
    {
        return Err(Failure::detail("Invalid source consent revision"));
    }
    Ok(response)
}

fn reply(result: Result<IpInsightConsentResponse, Failure>, serial: u64, generation: u64) -> Reply {
    Reply::new(move |app| {
        if app.link.is_connected()
            && app.dns_connection_generation == generation
            && app.settings.ip_insight_serial == serial
        {
            app.settings.data.ip_insight_consent = match result {
                Ok(consent) => Loadable::Ready(consent),
                Err(_) => {
                    app.settings
                        .refuse(super::Words::Key(text::IP_INSIGHT_READ_FAILED));
                    Loadable::NotLoaded
                }
            };
        }
    })
}

pub fn load(serial: u64, generation: u64) -> Job {
    Box::new(move |client| {
        reply(
            response(
                client,
                Op::IpInsightConsentGet,
                json!({"provider": "ip2location.io"}),
            ),
            serial,
            generation,
        )
    })
}

pub fn write(expected: Option<String>, allowed: bool, serial: u64, generation: u64) -> Job {
    Box::new(move |client| {
        let result = (|| {
            let revision = match expected {
                Some(revision) => revision,
                None => response(
                    client,
                    Op::IpInsightConsentPrepare,
                    json!({"provider": "ip2location.io"}),
                )?
                .revision
                .ok_or_else(|| Failure::detail("Missing source consent revision"))?,
            };
            response(
                client,
                Op::IpInsightConsentSet,
                json!({
                    "provider": "ip2location.io", "expected_revision": revision, "allowed": allowed
                }),
            )
        })();
        reply(result, serial, generation)
    })
}
