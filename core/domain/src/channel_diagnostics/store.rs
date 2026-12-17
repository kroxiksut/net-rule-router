use std::collections::VecDeque;
use std::mem::size_of;
use std::num::NonZeroUsize;
use std::time::Duration;

use super::{ChannelContext, Fact, FactSource, FactView, ObservationTime};

const MAX_FACTS: usize = 64;
const MAX_CONTEXT_BYTES: usize = 1024;
const MAX_INLINE_FACT_BYTES: usize = 2048;
const MAX_AGE: Duration = Duration::from_secs(10 * 60);

/// Ephemeral observations of one kind and source for a single principal and role.
/// The caller authenticates the principal, selects the context and owns the store's lifetime.
pub struct FactStore<S, T> {
    channel: ChannelContext,
    source: FactSource,
    facts: VecDeque<Fact<S, T>>,
    capacity: usize,
    earliest_observation: ObservationTime,
    last_now: ObservationTime,
    clock_valid: bool,
}

impl<S: Copy + Eq + 'static, T: Copy + 'static> FactStore<S, T> {
    /// Fixed-size subjects and readings keep owned diagnostic payloads bounded.
    pub fn new(
        channel: &ChannelContext,
        source: FactSource,
        capacity: NonZeroUsize,
        now: ObservationTime,
    ) -> Option<Self> {
        (context_fits(channel) && size_of::<Fact<S, T>>() <= MAX_INLINE_FACT_BYTES).then(|| Self {
            channel: channel.clone(),
            source,
            facts: VecDeque::new(),
            capacity: capacity.get().min(MAX_FACTS),
            earliest_observation: now,
            last_now: now,
            clock_valid: true,
        })
    }

    /// Adopt a new generation of the same principal and role; discard the old facts.
    pub fn advance(&mut self, channel: &ChannelContext, now: ObservationTime) -> bool {
        if channel.principal != self.channel.principal
            || channel.role != self.channel.role
            || channel.generation <= self.channel.generation
            || !context_fits(channel)
        {
            return false;
        }
        self.channel = channel.clone();
        self.facts.clear();
        self.earliest_observation = now;
        self.last_now = now;
        self.clock_valid = true;
        true
    }

    /// Refresh a subject without letting older readings overwrite newer ones.
    pub fn record(&mut self, mut fact: Fact<S, T>, now: ObservationTime) -> bool {
        if fact.channel != self.channel || fact.source != self.source || !self.maintain(now) {
            return false;
        }
        fact.valid_for = fact.valid_for.min(MAX_AGE);
        if fact.observed_at < self.earliest_observation || !fact.is_current_at(now) {
            return false;
        }
        if let Some(position) = self
            .facts
            .iter()
            .position(|old| old.subject == fact.subject)
        {
            if fact.observed_at < self.facts[position].observed_at {
                return false;
            }
            let _ = self.facts.remove(position);
        } else if self.facts.len() == self.capacity {
            let _ = self.facts.pop_front();
        }
        fact.channel = self.channel.clone();
        self.facts.push_back(fact);
        true
    }

    /// Removed or expired observations have no retained history.
    pub fn view(
        &mut self,
        channel: &ChannelContext,
        subject: &S,
        now: ObservationTime,
    ) -> FactView<'_, S, T> {
        if channel != &self.channel || !self.maintain(now) {
            return FactView::Unknown;
        }
        let fact = self.facts.iter().find(|fact| &fact.subject == subject);
        Fact::view(fact, channel, subject, now)
    }

    fn maintain(&mut self, now: ObservationTime) -> bool {
        if now < self.last_now {
            // Catching up with a prior clock reading cannot validate it again.
            self.facts.clear();
            self.clock_valid = false;
        }
        if !self.clock_valid {
            return false;
        }
        self.last_now = now;
        self.facts.retain(|fact| fact.is_current_at(now));
        true
    }
}

fn context_fits(channel: &ChannelContext) -> bool {
    let principal_bytes = channel.principal.as_stored().len();
    let adapter_bytes = channel.adapter_id.as_ref().map_or(0, String::len);
    principal_bytes.saturating_add(adapter_bytes) <= MAX_CONTEXT_BYTES
}
