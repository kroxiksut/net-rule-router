//! Correlate a TCP connect with an independently observed authorization.
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use super::{ConnectionObservation, ConnectionProgress, ConnectionVerdict, TransportProtocol};

/// Authorization precedes the connect. A small fixed window avoids attributing
/// a later reuse of the same socket tuple to an earlier application.
const AUTHORIZATION_WINDOW_MS: u64 = 50;
const BATCH_CAP: usize = 8192;
const TUPLE_CAP: usize = 64;

#[derive(Default)]
pub(super) struct TcpIdentityMerge {
    batches: VecDeque<Batch>,
}

#[derive(Default)]
struct Batch {
    attempts: Vec<ConnectionObservation>,
    permits: Vec<Permit>,
}

struct Permit {
    observation: ConnectionObservation,
    available: bool,
}

type Position = (usize, usize);
type Tuple = (SocketAddr, SocketAddr);

#[derive(Default)]
struct Group {
    attempts: Vec<Position>,
    permits: Vec<Position>,
}

impl TcpIdentityMerge {
    pub(super) fn merge(
        &mut self,
        connections: Vec<ConnectionObservation>,
        classifications: Vec<ConnectionObservation>,
        both_feeding: bool,
    ) -> Vec<ConnectionObservation> {
        let mut current = Batch::default();
        let mut output = Vec::new();
        for row in connections {
            if is_connect(&row) {
                current.attempts.push(row);
            } else {
                output.push(row);
            }
        }
        for row in classifications {
            if row.verdict != ConnectionVerdict::Permit {
                output.push(row);
            } else if is_identity_permit(&row) {
                current.permits.push(Permit {
                    observation: row,
                    available: true,
                });
            }
        }
        if !both_feeding || current.attempts.len() > BATCH_CAP || current.permits.len() > BATCH_CAP
        {
            if let Some(mut pending) = self.batches.pop_back() {
                output.append(&mut pending.attempts);
            }
            self.batches.clear();
            output.append(&mut current.attempts);
            return output;
        }

        self.batches.push_back(current);
        if self.batches.len() >= 2 {
            // Give the other source one further drain to deliver an event.
            // Keep the already emitted connects for one more drain so they
            // can still rule out an ambiguous reuse of the same tuple.
            let pending = self.batches.len() - 2;
            let mut rows = self.batches[pending].attempts.clone();
            for group in self.groups().into_values() {
                self.qualify_group(&group, pending, &mut rows);
            }
            output.append(&mut rows);
            if self.batches.len() > 2 {
                self.batches.pop_front();
            }
        }
        output
    }

    fn groups(&self) -> HashMap<Tuple, Group> {
        let mut groups = HashMap::<Tuple, Group>::new();
        for (batch_index, batch) in self.batches.iter().enumerate() {
            for (index, row) in batch.attempts.iter().enumerate() {
                groups
                    .entry(tuple(row))
                    .or_default()
                    .attempts
                    .push((batch_index, index));
            }
            for (index, row) in batch.permits.iter().enumerate() {
                groups
                    .entry(tuple(&row.observation))
                    .or_default()
                    .permits
                    .push((batch_index, index));
            }
        }
        groups
    }

    fn qualify_group(
        &mut self,
        group: &Group,
        pending: usize,
        output: &mut [ConnectionObservation],
    ) {
        if group.attempts.len() + group.permits.len() > TUPLE_CAP {
            for &(batch, index) in &group.permits {
                self.batches[batch].permits[index].available = false;
            }
            return;
        }
        for &(batch, index) in &group.permits {
            let at = self.batches[batch].permits[index]
                .observation
                .observed_unix_ms;
            let multiple_connects = group
                .attempts
                .iter()
                .filter(|&&(b, i)| possible_match(at, self.batches[b].attempts[i].observed_unix_ms))
                .nth(1)
                .is_some();
            if multiple_connects {
                self.batches[batch].permits[index].available = false;
            }
        }

        for &(_, index) in group
            .attempts
            .iter()
            .filter(|&&(batch, _)| batch == pending)
        {
            let row = &mut output[index];
            if row.process_path.is_some()
                || row.user_sid.is_some()
                || row.observed_unix_ms.is_none()
            {
                continue;
            }

            // Even a consumed permit is a possible competitor. Ignoring it
            // could let another authorization claim a later port reuse.
            let mut candidates = group.permits.iter().filter(|&&(batch, index)| {
                let permit = &self.batches[batch].permits[index].observation;
                possible_match(permit.observed_unix_ms, row.observed_unix_ms)
            });
            let Some(&(batch, permit_index)) = candidates.next() else {
                continue;
            };
            if candidates.next().is_some() {
                continue;
            }
            let permit = &mut self.batches[batch].permits[permit_index];
            if permit.available && permit.observation.observed_unix_ms.is_some() {
                row.process_path
                    .clone_from(&permit.observation.process_path);
                row.user_sid.clone_from(&permit.observation.user_sid);
                permit.available = false;
            }
        }
    }
}

fn tuple(row: &ConnectionObservation) -> Tuple {
    (row.local, row.remote)
}

fn tcp_endpoints(row: &ConnectionObservation) -> bool {
    row.protocol == TransportProtocol::Tcp
        && row.progress == ConnectionProgress::Attempt
        && row.local.port() != 0
        && row.remote.port() != 0
        && !row.local.ip().is_unspecified()
        && !row.remote.ip().is_unspecified()
}

fn is_connect(row: &ConnectionObservation) -> bool {
    tcp_endpoints(row) && row.verdict == ConnectionVerdict::Unknown && row.pid != 0
}

fn is_identity_permit(row: &ConnectionObservation) -> bool {
    tcp_endpoints(row)
        && row.pid == 0
        && row
            .process_path
            .as_deref()
            .is_some_and(|path| !path.is_empty())
        && row.user_sid.as_deref().is_some_and(|sid| !sid.is_empty())
}

fn possible_match(authorized_at: Option<u64>, connected_at: Option<u64>) -> bool {
    match (authorized_at, connected_at) {
        (Some(authorized_at), Some(connected_at)) => connected_at
            .checked_sub(authorized_at)
            .is_some_and(|delta| delta <= AUTHORIZATION_WINDOW_MS),
        // An event without time cannot attribute an owner, but it can make a
        // competing claim ambiguous if it has the same exact directed tuple.
        _ => true,
    }
}
