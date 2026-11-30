//! WHEN to enforce, and for WHOM — the neutral half of the enforcement loop.
//!
//! The mechanism is per-OS (nftables, WFP) and lives behind [`PolicyEnforcer`].
//! Who is present is per-OS too (logind, a tray connection) and lives behind
//! [`ActivePrincipalSource`]. What is left is policy, and it is the same
//! everywhere: ask who is here, plan for each of them, hand the whole set to the
//! platform in one pass.
//!
//! ## Two answers that must never be confused
//!
//! "Nobody is logged in" is an instruction: enforce nothing. "I could not ask"
//! is not — acting on it would tear down every user's policy at the moment the
//! system is least able to explain why. The cycle therefore leaves the platform
//! untouched when the authority is unavailable, and says so.
//!
//! ## Two mechanisms, applied in order
//!
//! Filters first, then routes. A route that steers traffic onto a link the
//! filters do not yet permit is a moment of blocked traffic; a filter that
//! permits a link no route points at is a moment of traffic taking the old path.
//! The second is the safer order to be caught mid-way in, and it is the order a
//! reconnect naturally wants.
//!
//! ## Why it applies on every tick, not only on change
//!
//! The plan is not the whole input: the interface a rule pins to is resolved
//! from live facts at apply time, so a link going down changes what should be
//! installed without changing the plan at all. Re-applying is idempotent by
//! construction on both platforms, which makes "apply every tick" the cheap and
//! correct option, and change detection a matter of what gets LOGGED.
//!
//! ## Except after a refusal that cannot change on its own
//!
//! A refusal the platform calls persistent (a ruleset `nft` rejects, a missing
//! privilege) meets the same plans the same way on every tick. Those plans are
//! not handed over again until they change — new rules or a channel coming or
//! going — or someone asks explicitly ([`PrincipalEnforcementCycle::request_retry`]).
//! The event fixes the cause; a timer only repeats the refusal.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use nrr_domain::user_principal::UserPrincipal;
use nrr_platform_api::active_principals::ActivePrincipalSource;
use nrr_platform_api::enforcement::{
    plan_delta, ApplyReport, ChannelAvailability, ChannelReport, EnforcementPlan,
    FilterApplyObservation, PolicyEnforcer,
};

/// Produces one principal's neutral plan from the stored policy.
///
/// `None` means there is nothing to enforce for them — no stored policy, or no
/// enabled rules. That is a legitimate answer, not a failure: a user who has not
/// set up routing has no policy, and inventing an empty one would be a decision
/// nobody made.
/// What planning for one principal found. "Could not read" is kept apart from
/// "nothing to plan": only the second may remove what is installed.
pub enum PlanRead {
    Planned(PlannedPolicy),
    /// No policy or no rules: nothing is planned, so nothing stays installed.
    NoPolicy,
    /// The inputs could not be read. The pass keeps the principal's last plan.
    Unreadable(String),
}

pub trait PrincipalPlanSource: Send + Sync {
    /// `availability` is what the platform can actually send over at this
    /// instant. It is an INPUT to the plan, not a detail of applying it: with
    /// the secondary gone, the intent stops being "pin this traffic to the
    /// tunnel" and becomes "block it or let it out over the primary", and only
    /// the user's fail-closed setting decides which.
    fn plan_for(
        &self,
        principal: &UserPrincipal,
        availability: ChannelAvailability,
    ) -> Option<PlannedPolicy>;

    /// [`Self::plan_for`] that says why there is no plan. Fixtures never fail
    /// to read their inputs.
    fn plan_read_for(
        &self,
        principal: &UserPrincipal,
        availability: ChannelAvailability,
    ) -> PlanRead {
        match self.plan_for(principal, availability) {
            Some(planned) => PlanRead::Planned(planned),
            None => PlanRead::NoPolicy,
        }
    }

    /// Called once before the pass's first `plan_for`.
    ///
    /// Every principal in a pass is planned against ONE machine, so a source
    /// that reads live facts takes them once here rather than per principal —
    /// otherwise two users could be planned against two different readings of
    /// the same instant. Default: nothing to do.
    fn begin_pass(&self) {}

    /// Called once after the pass's last `plan_for`, to publish what the pass
    /// learned about the machine as one view. Default: nothing to do.
    fn end_pass(&self) {}

    /// Who the machine's service accounts follow this pass, told right after
    /// [`Self::begin_pass`]. A source that plans their rules builds them for
    /// that user alone. Default: nothing to do.
    fn set_route_table_owner(&self, _owner: Option<&UserPrincipal>) {}
}

/// A plan together with how much of the user's asked-for protection it carries.
///
/// The second half travels WITH the plan rather than beside it, because the two
/// are read together or not at all: a plan whose shortfall is recorded somewhere
/// else is a plan that gets applied while the shortfall goes unmentioned.
pub struct PlannedPolicy {
    pub plan: EnforcementPlan,
    /// Origin of this plan's book only; other policy/machine inputs are separate.
    pub book_input: Option<Box<PolicyBookInput>>,
    /// Whether the protection in the plan is what the settings asked for.
    /// `false` means the platform cannot arm part of it — the cycle then says so
    /// on every pass.
    pub protection_complete: bool,
    /// Destinations the leak-guard is holding in this plan. Zero is the normal
    /// state; a non-zero count is the visible sign that a secondary link is gone
    /// and its traffic is being blocked rather than leaking to the primary.
    pub fail_closed_blocks: usize,
    /// The guard holds this principal's secondary traffic back, blocks or not.
    pub guard_holding: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyBookInput {
    pub consumer: String,
    pub source: crate::per_sid_orchestrator::BookSource,
    pub decode_generation: u64,
}

/// What one pass did. Returned rather than only logged, so a test asserts the
/// decision instead of scraping output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CycleOutcome {
    /// The plans in force were applied. `principals` is who they belong to.
    Applied {
        principals: Vec<String>,
        /// Mechanism activity in this call, not a certificate for this policy.
        filter_observation: FilterApplyObservation,
        /// Fresh book inputs submitted in this pass. Held plans are excluded;
        /// a successful backend return is not an attestation of OS coverage.
        book_inputs: Vec<PolicyBookInput>,
        report: ApplyReport,
        /// Whether the set of plans differs from the previous pass. Drives the
        /// log level only — never whether to apply.
        changed: bool,
        /// What differs from the previous pass, when it changed — the only way
        /// to tell a real change from a plan that flaps between two states.
        delta: Option<String>,
        /// Principals whose plan carries LESS protection than their settings
        /// ask for. Reported every pass, not once: an operator reading a single
        /// line about this run must not take it for full coverage.
        unprotected: Vec<String>,
        /// Destinations the leak-guard is holding across all plans.
        guarded: usize,
        /// What the route pass did, when a route mechanism is wired.
        routes: Option<Box<crate::route_apply::RouteApplyReport>>,
        /// Principals whose book or policy did not read this pass: their last
        /// plan was carried, or nothing was, while everyone else was applied.
        held_back: Vec<String>,
    },
    /// Nothing the pass reads has changed since the policy in force was
    /// applied, so neither planning nor the platform was asked.
    Unchanged,
    /// The active set could not be read; the platform was left as it was.
    AuthorityUnavailable { reason: String },
    /// The platform refused the plans. Whatever was installed before is still
    /// installed — the failure is reported, not silently absorbed.
    /// `persistent`: the same plans will not be tried again until they change.
    EnforcementFailed { reason: String, persistent: bool },
    /// These exact plans were refused persistently before, and nothing has
    /// changed since; the platform was not asked again.
    RefusalStands { reason: String },
    /// The cycle has been torn down and refuses to install anything more. A
    /// task that hung past the shutdown drain would otherwise reinstate the
    /// policy AFTER the stop removed it, leaving a stopped service's filters in
    /// the kernel.
    Stopped,
}

impl CycleOutcome {
    /// The existing apply/route error contract, not fresh proof of OS contents.
    /// A cached result can satisfy it; callers needing mechanism activity must
    /// also inspect `filter_observation` and the partial-result counts.
    /// Filters without their routes are half a policy: reported, not Ok.
    pub fn landed(&self) -> Result<(), String> {
        match self {
            Self::Applied { routes, .. } => {
                match routes.as_ref().and_then(|r| r.incomplete_reason()) {
                    Some(why) => Err(format!("filters applied but routes were not: {why}")),
                    None => Ok(()),
                }
            }
            Self::Unchanged => Ok(()),
            Self::EnforcementFailed { reason, .. } | Self::RefusalStands { reason } => {
                Err(reason.clone())
            }
            Self::AuthorityUnavailable { reason } => {
                Err(format!("could not determine who is logged in: {reason}"))
            }
            Self::Stopped => {
                Err("the service is stopping; the change was saved but not applied".to_owned())
            }
        }
    }
}

/// The neutral enforcement cycle.
pub struct PrincipalEnforcementCycle {
    principals: Arc<dyn ActivePrincipalSource>,
    plans: Arc<dyn PrincipalPlanSource>,
    enforcer: Arc<dyn PolicyEnforcer>,
    /// Installs the plans' route intents. `None` leaves the route table alone —
    /// honest on a host with no route mechanism wired, and the cycle then says
    /// so rather than implying traffic is being steered.
    routes: Option<Arc<crate::route_apply::PlannedRouteApplier>>,
    /// Where a principal is told that the protection their settings ask for is
    /// not fully in force, or is in force because of somebody else's. The log
    /// alone was not enough: nobody reads the service log to find out why their
    /// IPv6 stopped working.
    events: Option<Arc<crate::ipc_handlers::event_bus::EventBus>>,
    /// The coverage notices last published, as (principal, reason): one is
    /// published again only after it stopped being true.
    coverage_announced: Mutex<std::collections::BTreeSet<(String, &'static str)>>,
    /// The plans installed by the previous pass — and, because the lock is held
    /// for the WHOLE pass, the thing that serialises passes against each other.
    /// Three callers drive this cycle (the timer, an apply from the GUI, a link
    /// change), and two of them planning concurrently would let the slower one
    /// install its older view of the machine last.
    /// Shared so the change can be described after the lock is released.
    last_applied: Mutex<Option<Arc<Vec<EnforcementPlan>>>>,
    /// Mirrors "this pass is holding destinations back" for readers that must
    /// not treat a rule host as covered while it is armed — today the rule
    /// hostname seeder's retry pacing. `None` leaves them on calm pacing.
    fail_closed_posture: Option<crate::app_enforcement_status::FailClosedPostureStatus>,
    /// The OS resolver cache, flushed when that posture changes: answers
    /// cached on the other side of the change would outlive it.
    dns_cache_control: Option<Arc<dyn nrr_platform_api::DnsCacheControlPort>>,
    /// Plans the platform refused persistently, with its reason. Only touched
    /// under the pass lock.
    refused: Mutex<Option<(Vec<EnforcementPlan>, String)>>,
    /// Set by [`PrincipalEnforcementCycle::request_retry`]; consumed by the next
    /// pass, which then hands refused plans over again.
    retry_requested: AtomicBool,
    /// Latched by [`PrincipalEnforcementCycle::teardown`]; never cleared.
    stopped: AtomicBool,
    /// Epoch seconds the last pass finished, whatever its outcome; starts at
    /// construction so a first pass that never returns still goes stale.
    last_pass_at: AtomicU64,
    /// What lets a pass asked for by a timer or an event be skipped when none of
    /// its inputs moved. `None` = every pass plans and applies.
    inputs: Option<crate::pass_inputs::PassInputs>,
    /// Breaks the connections a pass left on their old path. `None` leaves
    /// them to finish there.
    flow_reset: Option<Arc<crate::plan_flow_reset::PlanFlowReset>>,
    /// Told after each pass that found somebody present. Set once, after
    /// construction: its consumer is built from hooks that drive this cycle.
    presence_listener: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
    /// Whether the last pass's authority named anybody.
    someone_present: AtomicBool,
    /// The present user whose routes the service accounts follow.
    route_owner: Arc<crate::route_table_owner::RouteTableOwner>,
    /// Tells each present principal whether their channels carry their rules.
    /// `None` reports nothing.
    channel_status: Option<crate::channel_status::ChannelStatusPublisher>,
    /// Who asked for their routing to be paused, as stored principals. A paused
    /// principal is left out of the pass entirely, so the platform drops their
    /// filters and routes on the pass that reads the flag. `None` = nobody.
    paused: Option<Arc<dyn Fn() -> Vec<String> + Send + Sync>>,
    /// Whether a pause keeps the user's rule routes (the stored stop setting,
    /// read per pass). Their filters, fail-closed and block-all still go.
    keep_routes_when_paused: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// The route-only plans last applied for paused principals who keep their
    /// routes, carried while their book cannot be read. Only touched under the
    /// pass lock.
    paused_routes: Mutex<Vec<EnforcementPlan>>,
    /// Where each pass's verdict lands on `HealthComponent::Apply`. Set once,
    /// after construction, like the presence listener.
    health: std::sync::OnceLock<Arc<crate::health::HealthAggregator>>,
}

/// One line counting what changed between two passes, per principal. Counts
/// only: the line has no principal of its own, so every user may read it, and
/// a destination in it would tell one user where another's rules send them.
fn describe_change(old: &[EnforcementPlan], new: &[EnforcementPlan]) -> String {
    // Principals by position, not name: the names are redacted elsewhere on
    // the same line, and free text would carry them past the redaction.
    let mut parts = Vec::new();
    for (n, plan) in new.iter().enumerate() {
        let Some(before) = old.iter().find(|p| p.principal == plan.principal) else {
            parts.push(format!("#{n}: new"));
            continue;
        };
        let flows = plan_delta(before, plan);
        let (routes_added, routes_removed) = route_delta(before, plan);
        parts.push(format!(
            "#{n}: flows +{} -{}{}, routes +{routes_added} -{routes_removed}",
            flows.added.len(),
            flows.removed.len(),
            if flows.reordered { " reordered" } else { "" },
        ));
    }
    let gone = old
        .iter()
        .filter(|plan| !new.iter().any(|p| p.principal == plan.principal))
        .count();
    if gone > 0 {
        parts.push(format!("{gone} gone"));
    }
    parts.join(" | ")
}

/// One example each way per changed principal, at debug and stamped with
/// that principal: the destination is theirs, and the audience scoping and
/// field redaction apply only to a line that says whose it is.
fn log_change_samples(old: &[EnforcementPlan], new: &[EnforcementPlan]) {
    if !tracing::enabled!(target: "nrr::enforcement", tracing::Level::DEBUG) {
        return;
    }
    for plan in new {
        let Some(before) = old.iter().find(|p| p.principal == plan.principal) else {
            continue;
        };
        let flows = plan_delta(before, plan);
        let sample = |f: &nrr_platform_api::enforcement::FlowRule| {
            format!("{:?} {:?} {:?}", f.verdict, f.precedence.class, f.flow.dst)
        };
        let added = flows.added.first().map(|&i| sample(&plan.flows[i]));
        let removed = flows.removed.first().map(|&i| sample(&before.flows[i]));
        if added.is_none() && removed.is_none() {
            continue;
        }
        tracing::debug!(
            target: "nrr::enforcement",
            sid = plan.principal.as_stored(),
            added_address = added.as_deref().unwrap_or("-"),
            removed_address = removed.as_deref().unwrap_or("-"),
            "plan change sample",
        );
    }
}

fn route_delta(old: &EnforcementPlan, new: &EnforcementPlan) -> (usize, usize) {
    use std::collections::HashSet;
    let before: HashSet<_> = old.routes.iter().collect();
    let after: HashSet<_> = new.routes.iter().collect();
    (
        after.difference(&before).count(),
        before.difference(&after).count(),
    )
}

/// Whether this plan asks for something the packet layer will apply to the
/// WHOLE machine: an `AllPackets` block, on a platform whose packet layer
/// carries no user (WFP: `FWPM_CONDITION_ALE_USER_ID` exists only on the ALE
/// layers).
fn plan_cuts_machine_wide(plan: &EnforcementPlan, packet_blocks_scoped: bool) -> bool {
    use nrr_platform_api::enforcement::{Coverage, Verdict};
    !packet_blocks_scoped
        && plan
            .flows
            .iter()
            .any(|f| f.verdict == Verdict::Block && f.coverage == Coverage::AllPackets)
}

impl PrincipalEnforcementCycle {
    pub fn new(
        principals: Arc<dyn ActivePrincipalSource>,
        plans: Arc<dyn PrincipalPlanSource>,
        enforcer: Arc<dyn PolicyEnforcer>,
    ) -> Self {
        Self {
            principals,
            plans,
            enforcer,
            routes: None,
            events: None,
            coverage_announced: Mutex::new(std::collections::BTreeSet::new()),
            fail_closed_posture: None,
            dns_cache_control: None,
            last_applied: Mutex::new(None),
            refused: Mutex::new(None),
            retry_requested: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            last_pass_at: AtomicU64::new(epoch_secs()),
            inputs: None,
            flow_reset: None,
            presence_listener: std::sync::OnceLock::new(),
            someone_present: AtomicBool::new(false),
            route_owner: Arc::default(),
            channel_status: None,
            paused: None,
            keep_routes_when_paused: None,
            paused_routes: Mutex::new(Vec::new()),
            health: std::sync::OnceLock::new(),
        }
    }

    /// Report every pass on `HealthComponent::Apply`; a later call is ignored.
    pub fn set_health(&self, health: Arc<crate::health::HealthAggregator>) {
        let _ = self.health.set(health);
    }

    /// Read, once per pass, who paused their routing (stored principals). They
    /// are planned for as if absent: the same pass that installs everyone else
    /// removes their filters and routes, and the next resume puts them back.
    #[must_use]
    pub fn with_paused_principals(
        mut self,
        paused: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    ) -> Self {
        self.paused = Some(paused);
        self
    }

    /// Read, once per pass, whether a paused principal keeps the routes their
    /// rules ask for. Unset = a pause removes them with everything else.
    #[must_use]
    pub fn with_keep_routes_when_paused(
        mut self,
        keep: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        self.keep_routes_when_paused = Some(keep);
        self
    }

    /// Report each present principal's channel status on `board`, which the
    /// snapshot serves and the outage list listens to; pushed through the
    /// events attached with [`Self::with_events`].
    #[must_use]
    pub fn with_enforcement_status(
        mut self,
        board: crate::app_enforcement_status::RouteEnforcementStatus,
    ) -> Self {
        self.channel_status = Some(crate::channel_status::ChannelStatusPublisher::new(board));
        self
    }

    /// Offer the sole default-route holder to a principal who bound nothing.
    /// After [`Self::with_enforcement_status`], whose publisher it extends.
    #[must_use]
    pub fn with_primary_suggestion(
        mut self,
        suggest: crate::channel_status::PrimarySuggestionFn,
    ) -> Self {
        self.channel_status = self
            .channel_status
            .map(|publisher| publisher.with_primary_suggestion(suggest));
        self
    }

    /// The board this cycle reports on, when it reports.
    pub fn enforcement_status(
        &self,
    ) -> Option<crate::app_enforcement_status::RouteEnforcementStatus> {
        self.channel_status.as_ref().map(|p| p.board().clone())
    }

    /// Share the route-table owner with a consumer built before this cycle
    /// (the enforcer, whose machine-scope rules follow the same user).
    #[must_use]
    pub fn with_route_table_owner(
        mut self,
        owner: Arc<crate::route_table_owner::RouteTableOwner>,
    ) -> Self {
        self.route_owner = owner;
        self
    }

    /// Who owns the route table as of the last pass that read presence.
    pub fn route_table_owner(&self) -> Arc<crate::route_table_owner::RouteTableOwner> {
        Arc::clone(&self.route_owner)
    }

    /// Call `listener` after every pass that finds somebody present, with the
    /// pass lock released: the presence poll for a consumer no sign-in event
    /// reaches. A second listener is ignored.
    pub fn set_presence_listener(&self, listener: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.presence_listener.set(listener);
    }

    /// Tear down, after each pass that changes what a destination's traffic
    /// does, the plan owner's connections that predate the change: a socket
    /// keeps the path it was opened on.
    #[must_use]
    pub fn with_flow_reset(mut self, reset: Arc<crate::plan_flow_reset::PlanFlowReset>) -> Self {
        self.flow_reset = Some(reset);
        self
    }

    /// Let passes asked for by a timer or an event skip when `inputs` say nothing
    /// changed. An apply the user asked for never skips.
    #[must_use]
    pub fn with_pass_inputs(mut self, inputs: crate::pass_inputs::PassInputs) -> Self {
        self.inputs = Some(inputs);
        self
    }

    /// Attach the push bus so coverage notices reach the principals they
    /// concern.
    #[must_use]
    pub fn with_events(mut self, events: Arc<crate::ipc_handlers::event_bus::EventBus>) -> Self {
        self.events = Some(events);
        self
    }

    /// Publish "the guard is holding destinations back" so the rule-hostname
    /// seeder can tighten its retry pacing: while the guard blocks, a rule host
    /// with no cached address has nothing protecting it at all.
    #[must_use]
    pub fn with_fail_closed_posture_status(
        mut self,
        status: crate::app_enforcement_status::FailClosedPostureStatus,
    ) -> Self {
        self.fail_closed_posture = Some(status);
        self
    }

    /// Flush the OS resolver cache as the guard takes hold or lets go.
    #[must_use]
    pub fn with_dns_cache_control(
        mut self,
        control: Arc<dyn nrr_platform_api::DnsCacheControlPort>,
    ) -> Self {
        self.dns_cache_control = Some(control);
        self
    }

    /// Attach the route applier. Builder-style because a host without a route
    /// mechanism is a legitimate configuration, not a broken one.
    #[must_use]
    pub fn with_routes(mut self, routes: Arc<crate::route_apply::PlannedRouteApplier>) -> Self {
        self.routes = Some(routes);
        self
    }

    /// The authority this cycle asks who is present, for logs.
    pub fn authority(&self) -> &'static str {
        self.principals.authority()
    }

    /// Run one pass. Passes are serialised: see `last_applied`.
    pub fn tick(&self) -> CycleOutcome {
        self.pass(false)
    }

    fn pass(&self, skip_if_unchanged: bool) -> CycleOutcome {
        let outcome = self.run_pass(skip_if_unchanged);
        self.last_pass_at.store(epoch_secs(), Ordering::Relaxed);
        if let Some(health) = self.health.get() {
            crate::apply_health::report_cycle_outcome(health, &outcome);
        }
        if self.someone_present.load(Ordering::Acquire) {
            if let Some(listener) = self.presence_listener.get() {
                listener();
            }
        }
        outcome
    }

    /// Let the next pass hand over plans refused before — for an explicit
    /// request (an apply from the GUI), which may follow a fix the plans do not
    /// show, or somebody else removing what was installed.
    pub fn request_retry(&self) {
        self.retry_requested.store(true, Ordering::Release);
        self.enforcer.distrust_installed();
    }

    /// When the last pass finished, in epoch seconds — a watchdog's evidence
    /// that enforcement is not wedged (a hung `nft` holds the pass lock).
    pub fn last_pass_epoch_secs(&self) -> u64 {
        self.last_pass_at.load(Ordering::Relaxed)
    }

    fn run_pass(&self, skip_if_unchanged: bool) -> CycleOutcome {
        let mut last = self.last_applied.lock().unwrap_or_else(|p| p.into_inner());
        // The cycle's own stop flag is set by `teardown`, which runs after the
        // tasks are drained; the process-wide latch flips the moment the stop
        // is requested. Policy applied between the two outlives the daemon.
        if self.stopped.load(Ordering::Acquire) || crate::teardown_in_progress() {
            return CycleOutcome::Stopped;
        }
        let mut timings = crate::phase_timings::PhaseTimings::start();
        let present = match self.principals.present_principals() {
            Ok(present) => present,
            Err(e) => {
                self.someone_present.store(false, Ordering::Release);
                return CycleOutcome::AuthorityUnavailable {
                    reason: e.to_string(),
                };
            }
        };

        // Presence is about the person, not their policy: a paused user is
        // still signed in, and what listens here (the resolver) serves them.
        self.someone_present
            .store(!present.is_empty(), Ordering::Release);
        // A paused principal is not planned for, not routed, not an owner: the
        // pass treats them as signed out until they resume.
        let paused = self.paused.as_ref().map(|read| read()).unwrap_or_default();
        let keep_paused_routes = !paused.is_empty()
            && self
                .keep_routes_when_paused
                .as_ref()
                .is_some_and(|read| read());
        let (paused_present, present): (Vec<_>, Vec<_>) = present
            .into_iter()
            .partition(|p| paused.iter().any(|s| s == p.principal.as_stored()));
        let owner = crate::route_table_owner::choose_route_table_owner(&present).cloned();
        // Routes only: a lone paused user still owns the one-table pass.
        let route_owner = if keep_paused_routes && owner.is_none() {
            crate::route_table_owner::choose_route_table_owner(&paused_present).cloned()
        } else {
            owner.clone()
        };
        let paused_kept: Vec<UserPrincipal> = if keep_paused_routes {
            paused_present.into_iter().map(|p| p.principal).collect()
        } else {
            Vec::new()
        };
        let active: Vec<UserPrincipal> = present.into_iter().map(|p| p.principal).collect();
        let reports: Vec<ChannelReport> = active
            .iter()
            .map(|principal| self.enforcer.channel_report(principal))
            .collect();
        let availability: Vec<ChannelAvailability> =
            reports.iter().map(ChannelReport::availability).collect();
        // Before the skip below: a binding gone long enough is news although
        // nothing the pass reads has moved.
        if let Some(status) = self.channel_status.as_ref() {
            status.observe(
                self.events.as_deref(),
                active.iter().map(UserPrincipal::as_stored).zip(&reports),
                std::time::Instant::now(),
            );
        }
        let fingerprint = self
            .inputs
            .as_ref()
            .and_then(|inputs| inputs.fingerprint(&(&active, &availability, &owner, &paused_kept)));
        timings.mark("authority");
        if skip_if_unchanged && !self.retry_requested.load(Ordering::Acquire) {
            if let (Some(inputs), Some(fp)) = (self.inputs.as_ref(), fingerprint) {
                if inputs.is_settled(fp) {
                    return CycleOutcome::Unchanged;
                }
            }
        }
        // Read before any plan's inputs: a first-contact route installed from
        // here on is newer than this pass's plans, and the route apply keeps it.
        let planned_at = self.routes.as_ref().map(|applier| applier.plan_origin());
        self.plans.begin_pass();
        self.plans.set_route_table_owner(owner.as_ref());
        let mut plans: Vec<EnforcementPlan> = Vec::new();
        let mut unprotected: Vec<String> = Vec::new();
        let mut wants_machine_wide_cut: std::collections::BTreeMap<String, bool> =
            std::collections::BTreeMap::new();
        let packet_blocks_scoped = self.enforcer.packet_blocks_follow_the_principal();
        let mut guarded = 0usize;
        let mut holding = std::collections::BTreeSet::new();
        let mut flush_os_dns = false;
        // Principals whose inputs could not be read this pass. Their last plan
        // is carried forward; with none to carry, the pass changes nothing.
        let mut held_back: Vec<String> = Vec::new();
        let mut book_inputs = Vec::new();
        for (principal, availability) in active.iter().zip(availability.iter().copied()) {
            let planned = match self.plans.plan_read_for(principal, availability) {
                PlanRead::Planned(planned) => planned,
                PlanRead::NoPolicy => continue,
                PlanRead::Unreadable(reason) => {
                    held_back.push(principal.as_stored().to_owned());
                    let previous = last
                        .as_deref()
                        .and_then(|plans| plans.iter().find(|p| p.principal == *principal))
                        .cloned();
                    // A carried plan carries its posture too.
                    if self
                        .fail_closed_posture
                        .as_ref()
                        .is_some_and(|p| p.armed_for(principal.as_stored()))
                    {
                        holding.insert(principal.as_stored().to_owned());
                    }
                    match previous {
                        Some(plan) => plans.push(plan),
                        // Nothing to carry: this user alone is skipped. Holding
                        // the whole pass for them would leave another user's
                        // tunnel loss unanswered. Health is read by every
                        // client: who and why go to the audience-scoped log.
                        None => tracing::warn!(
                            target: "nrr::enforcement",
                            sid = principal.as_stored(),
                            reason = %reason,
                            "rule book unreadable and nothing applied yet to keep"
                        ),
                    }
                    continue;
                }
            };
            if !planned.protection_complete {
                unprotected.push(principal.as_stored().to_owned());
            }
            // What each principal's own plan asks of the packet layer. Used
            // below to find the ones who are about to lose ICMP and IPv6
            // because somebody ELSE asked for it.
            wants_machine_wide_cut.insert(
                principal.as_stored().to_owned(),
                plan_cuts_machine_wide(&planned.plan, packet_blocks_scoped),
            );
            guarded += planned.fail_closed_blocks;
            if planned.guard_holding {
                holding.insert(principal.as_stored().to_owned());
            }
            if let Some(input) = planned.book_input {
                book_inputs.push(*input);
            }
            plans.push(planned.plan);
        }

        self.plans.end_pass();
        // Everyone present unreadable and nothing to carry: an empty set would
        // strip what a previous instance left, so the pass changes nothing.
        if plans.is_empty() && !held_back.is_empty() {
            if let Some(inputs) = self.inputs.as_ref() {
                inputs.unsettle();
            }
            return CycleOutcome::EnforcementFailed {
                persistent: false,
                reason: "rule book unreadable for a present user and nothing applied yet to keep"
                    .to_owned(),
            };
        }
        let changed = last.as_deref().map(Vec::as_slice) != Some(plans.as_slice());
        timings.mark("plan");

        // Recorded before the enforcer runs, which may read it.
        self.route_owner.record(owner.as_ref());
        self.route_owner.record_served(&active);

        // Planning above is not instant, and a stop can land inside it.
        if crate::teardown_in_progress() {
            return CycleOutcome::Stopped;
        }
        let mut refused = self.refused.lock().unwrap_or_else(|p| p.into_inner());
        let retry_requested = self.retry_requested.swap(false, Ordering::AcqRel);
        if let Some((refused_plans, reason)) = refused.as_ref() {
            if !retry_requested && *refused_plans == plans {
                return CycleOutcome::RefusalStands {
                    reason: reason.clone(),
                };
            }
        }
        let result = self.enforcer.enforce_observed(&plans);
        timings.mark("filters");
        *refused = match &result {
            Err(e) if e.is_persistent() => Some((plans.clone(), e.to_string())),
            _ => None,
        };
        drop(refused);
        // The plans this pass replaced and installed, when they differ; the
        // change is described once the pass lock is released.
        let mut replaced = None;
        let mut outcome = match result {
            Ok(observed) => {
                let report = observed.report;
                let principals = plans
                    .iter()
                    .map(|p| p.principal.as_stored().to_owned())
                    .collect();

                // Routes come after the filters that guard them. A failure here
                // is NOT fatal to the pass: the filters are installed and the
                // traffic they guard is contained; what is missing is the
                // steering, and the caller reports that rather than discarding
                // a policy that is already half in force.
                let routes = self.routes.as_ref().map(|applier| {
                    // A paused user's plan reaches the routes without its
                    // flows: the filters stay out of the enforcer's input.
                    let mut route_plans = plans.clone();
                    let mut route_present = active.clone();
                    let mut kept = self.paused_routes.lock().unwrap_or_else(|p| p.into_inner());
                    let mut next_kept = Vec::with_capacity(paused_kept.len());
                    for principal in &paused_kept {
                        let availability = self.enforcer.channel_report(principal).availability();
                        let plan = match self.plans.plan_read_for(principal, availability) {
                            PlanRead::Planned(planned) => Some(planned.plan),
                            PlanRead::NoPolicy => None,
                            // An unreadable book keeps the routes last applied;
                            // dropping them would undo the pause's own promise.
                            PlanRead::Unreadable(_) => {
                                held_back.push(principal.as_stored().to_owned());
                                kept.iter()
                                    .chain(last.as_deref().into_iter().flatten())
                                    .find(|p| p.principal == *principal)
                                    .cloned()
                            }
                        };
                        if let Some(mut plan) = plan {
                            plan.flows.clear();
                            route_plans.push(plan.clone());
                            route_present.push(principal.clone());
                            next_kept.push(plan);
                        }
                    }
                    *kept = next_kept;
                    drop(kept);
                    let pass = crate::route_apply::RoutePass {
                        plans: &route_plans,
                        present: &route_present,
                        owner: route_owner.as_ref(),
                        planned_at: planned_at.unwrap_or_else(|| applier.plan_origin()),
                    };
                    applier.apply_pass(pass).unwrap_or_else(|reason| {
                        crate::route_apply::RouteApplyReport {
                            failure: Some(reason),
                            ..Default::default()
                        }
                    })
                });
                timings.mark("routes");
                let routes_failed = routes.as_ref().is_some_and(|r| r.failure.is_some());
                let routes_incomplete = routes.as_ref().is_some_and(|r| r.is_incomplete());

                if let Some(flow_reset) = self.flow_reset.as_ref() {
                    if routes_failed {
                        flow_reset.defer();
                    } else {
                        flow_reset.after_apply(
                            &plans,
                            changed,
                            |principal| {
                                active
                                    .iter()
                                    .zip(&availability)
                                    .any(|(p, a)| p == principal && a.secondary)
                            },
                            |principal| self.enforcer.flow_links(principal),
                        );
                    }
                    timings.mark("flow-reset");
                }

                if changed {
                    self.notify_coverage(&unprotected, &wants_machine_wide_cut);
                }
                if let Some(posture) = self.fail_closed_posture.as_ref() {
                    flush_os_dns = posture.set_holding(std::mem::take(&mut holding));
                }
                let installed = Arc::new(plans);
                if let Some(previous) = last.replace(Arc::clone(&installed)) {
                    if changed {
                        replaced = Some((previous, installed));
                    }
                }
                // A failed route apply usually leaves the table as it was, so
                // nothing in the inputs would move to bring the retry back;
                // neither does a book that did not read.
                if let Some(inputs) = self.inputs.as_ref() {
                    match fingerprint {
                        Some(fp) if !routes_incomplete && held_back.is_empty() => inputs.settle(fp),
                        _ => inputs.unsettle(),
                    }
                }
                CycleOutcome::Applied {
                    principals,
                    filter_observation: observed.observation,
                    book_inputs,
                    report,
                    changed,
                    delta: None,
                    unprotected,
                    guarded,
                    routes: routes.map(Box::new),
                    held_back,
                }
            }
            // Deliberately NOT recorded as applied: the kernel does not hold
            // what it refused, whether or not the next tick tries again.
            Err(e) => {
                if let Some(inputs) = self.inputs.as_ref() {
                    inputs.unsettle();
                }
                CycleOutcome::EnforcementFailed {
                    persistent: e.is_persistent(),
                    reason: e.reason,
                }
            }
        };
        drop(last);
        // Outside the pass lock: `resolvectl` may take seconds, and a DNS
        // query waiting on the pass would spend its budget on it.
        if flush_os_dns {
            self.flush_os_dns_cache();
        }
        if let Some((previous, installed)) = replaced {
            if let CycleOutcome::Applied { delta, .. } = &mut outcome {
                *delta = Some(describe_change(&previous, &installed));
            }
            log_change_samples(&previous, &installed);
        }
        crate::phase_timings::report_if_slow(
            &timings,
            "principal-enforcement",
            crate::phase_timings::slow_threshold_for(
                crate::service_tasks::PRINCIPAL_ENFORCEMENT_INTERVAL,
            ),
        );
        outcome
    }

    /// Run one pass and report it. `trigger` names what asked for the pass —
    /// the timer, a link change, an apply from the GUI — because the same
    /// outcome means different things depending on what provoked it.
    pub fn tick_logged(&self, trigger: &'static str) -> CycleOutcome {
        let outcome = self.tick();
        log_outcome(&outcome, trigger, self.authority());
        outcome
    }

    /// [`Self::tick_logged`] for a timer or an event that may have changed
    /// nothing: the pass is skipped when its inputs are the ones last applied.
    pub fn tick_if_changed_logged(&self, trigger: &'static str) -> CycleOutcome {
        let outcome = self.pass(true);
        log_outcome(&outcome, trigger, self.authority());
        outcome
    }

    /// Who a pass would plan for now, as stored principals; nobody when the
    /// authority cannot answer.
    pub fn present_stored(&self) -> Vec<String> {
        self.principals
            .present_principals()
            .map(|present| {
                present
                    .into_iter()
                    .map(|p| p.principal.as_stored().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Plan `stored`'s policy as a pass would now and ask the platform whether
    /// it would take it, installing nothing — the pre-flight of a strict
    /// activation, whose caller previews the candidate rules on this thread.
    /// Only that principal is planned, so another user's rules can never
    /// refuse this one's change. Absent, paused or without policy, a pass
    /// would plan nothing for them either: nothing to check.
    pub fn check_for(&self, stored: &str) -> Result<(), String> {
        // Held like a pass: planning drops the machine reading a concurrent
        // pass may be planning against.
        let _pass = self.last_applied.lock().unwrap_or_else(|p| p.into_inner());
        if self.stopped.load(Ordering::Acquire) || crate::teardown_in_progress() {
            return Err("the service is stopping; the change was not checked".to_owned());
        }
        let present = self
            .principals
            .present_principals()
            .map_err(|e| format!("could not determine who is logged in: {e}"))?;
        let paused = self.paused.as_ref().map(|read| read()).unwrap_or_default();
        if paused.iter().any(|s| s == stored) {
            return Ok(());
        }
        let Some(principal) = present
            .into_iter()
            .map(|p| p.principal)
            .find(|p| p.as_stored() == stored)
        else {
            return Ok(());
        };
        let availability = self.enforcer.channel_report(&principal).availability();
        self.plans.begin_pass();
        let plan = match self.plans.plan_read_for(&principal, availability) {
            PlanRead::Planned(planned) => planned.plan,
            PlanRead::NoPolicy => return Ok(()),
            PlanRead::Unreadable(reason) => {
                return Err(format!("the rules could not be read: {reason}"));
            }
        };
        self.enforcer
            .check(std::slice::from_ref(&plan))
            .map_err(|failure| failure.reason)
    }

    /// Tell the principals who need to know, and only them.
    ///
    /// Published when a principal's coverage CHANGES, never again while it
    /// holds: the plans change whenever anyone edits a rule, and a notice
    /// repeated each time is one the user learns to dismiss without reading.
    fn notify_coverage(
        &self,
        unprotected: &[String],
        wants_machine_wide_cut: &std::collections::BTreeMap<String, bool>,
    ) {
        let mut standing: std::collections::BTreeSet<(String, &'static str)> = unprotected
            .iter()
            .map(|sid| (sid.clone(), "blanket-block-not-armed"))
            .collect();
        // Somebody armed a cut the packet layer cannot scope. Everyone else
        // active loses ICMP and IPv6 without having asked for it, so they are
        // told - the alternative was that their network changed silently.
        // Only where a cut cannot be limited to one account: per user elsewhere.
        let anybody_cuts = !nrr_platform_api::enforcement::EnforcementCapabilities::current()
            .per_user_all_protocol_scoping
            && wants_machine_wide_cut.values().any(|v| *v);
        if anybody_cuts {
            standing.extend(
                wants_machine_wide_cut
                    .iter()
                    .filter(|(_, wants)| !**wants)
                    .map(|(sid, _)| (sid.clone(), "machine-wide-cut-by-another-user")),
            );
        }
        let fresh: Vec<(String, &'static str)> = {
            let mut announced = self
                .coverage_announced
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let fresh = standing.difference(&announced).cloned().collect();
            *announced = standing;
            fresh
        };
        let Some(bus) = self.events.as_ref() else {
            return;
        };
        for (sid, reason) in fresh {
            bus.publish_for(
                sid,
                nrr_shared::ipc_payloads::StatusUpdateEvent::ProtectionCoverageChanged {
                    reason: reason.to_string(),
                },
            );
        }
    }

    /// Remove everything this product installed. Called on graceful stop: a
    /// daemon that exits leaving its policy in the kernel leaves the machine
    /// enforcing rules nothing is maintaining any more.
    pub fn teardown(&self) -> Result<(), String> {
        use crate::lifecycle_matrix::{FilterTeardown, RouteTeardown, StopPlan};
        self.teardown_with(StopPlan {
            routes: RouteTeardown::RemoveAll,
            filters: FilterTeardown::RemoveAll,
        })
    }

    /// [`Self::teardown`] following a stop plan, in [`TEARDOWN_ORDER`]: routes
    /// go first and the filters last, under a deadline. Between the two a rule
    /// host is blocked, never leaked; a plan that keeps everything (a machine
    /// shutdown) only latches the cycle.
    ///
    /// [`TEARDOWN_ORDER`]: crate::lifecycle_matrix::TEARDOWN_ORDER
    pub fn teardown_with(&self, plan: crate::lifecycle_matrix::StopPlan) -> Result<(), String> {
        use crate::lifecycle_matrix::{
            within_deadline, FilterTeardown, RouteTeardown, FILTER_TEARDOWN_DEADLINE,
        };
        // Held for the whole teardown, and the latch is set inside it: a pass
        // already under way finishes, no later one starts, and the last word on
        // the kernel's contents is this one.
        let _pass = self.last_applied.lock().unwrap_or_else(|p| p.into_inner());
        self.stopped.store(true, Ordering::Release);
        let routes = match (plan.routes, self.routes.as_ref()) {
            (RouteTeardown::Keep, _) | (_, None) => Ok(()),
            (RouteTeardown::KeepRuleRoutes, Some(applier)) => {
                applier.retain_rule_routes().map(|report| {
                    tracing::info!(
                        target: "nrr::enforcement",
                        msg_key = "principal-stop-kept-rule-routes",
                        removed_overlays = report.removed,
                        "service stopping — kept the rule routes on the additional link; removed our overlays",
                    );
                })
            }
            (RouteTeardown::RemoveAll, Some(applier)) => applier.clear().map(|_| ()),
        };
        let filters = match plan.filters {
            FilterTeardown::Keep => Ok(()),
            FilterTeardown::RemoveAll => {
                let enforcer = Arc::clone(&self.enforcer);
                match within_deadline("filter-teardown", FILTER_TEARDOWN_DEADLINE, move || {
                    enforcer.teardown()
                }) {
                    Some(outcome) => outcome.map_err(|e| e.to_string()),
                    None => Err(format!(
                        "filter removal did not finish within {} s",
                        FILTER_TEARDOWN_DEADLINE.as_secs()
                    )),
                }
            }
        };
        match (filters, routes) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(f), Err(r)) => Err(format!("{f}; {r}")),
            (Err(e), _) | (_, Err(e)) => Err(e),
        }
    }
}

fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Report one pass. Shared by every caller so a pass provoked by a link change
/// reads the same as the timer's, differing only in `trigger`.
pub fn log_outcome(outcome: &CycleOutcome, trigger: &'static str, authority: &'static str) {
    match outcome {
        CycleOutcome::Applied {
            principals,
            filter_observation,
            report,
            changed,
            delta,
            unprotected,
            guarded,
            routes,
            held_back,
            ..
        } => {
            // Every pass: a user whose book stopped reading keeps yesterday's
            // policy, and a single line about it must not scroll away.
            if !held_back.is_empty() {
                tracing::warn!(
                    target: "nrr::enforcement",
                    msg_key = "principal-plan-held-back-unreadable",
                    trigger,
                    principals = ?held_back,
                    "rule book or policy unreadable: last applied plan kept, or nothing, for these users",
                );
            }
            // Routes are the half that STEERS traffic. Their failure is
            // reported at error level even though the filters landed: with the
            // filters in force and no route, a rule meant to send a host over
            // the tunnel silently blocks it instead.
            if let Some(routes) = routes {
                if let Some(failure) = &routes.failure {
                    tracing::error!(
                        target: "nrr::routes",
                        msg_key = "principal-routes-apply-failed",
                        trigger,
                        reason = %failure,
                        "routes could NOT be applied: traffic is filtered but not steered",
                    );
                }
                if !routes.unresolved.is_empty() {
                    use crate::route_apply::RouteResolutionReason;
                    for reason in &routes.unresolved_reasons {
                        match reason {
                            RouteResolutionReason::SecondaryUnavailable => tracing::warn!(
                                target: "nrr::routes",
                                msg_key = "principal-routes-unresolved-no-link",
                                trigger,
                                "no live additional interface to steer through; some routes were not installed",
                            ),
                            RouteResolutionReason::Ipv6ForwardingUnavailable => tracing::warn!(
                                target: "nrr::routes",
                                msg_key = "principal-routes-unresolved-ipv6",
                                trigger,
                                "the selected interface has no usable IPv6 forwarding path; some routes were not installed",
                            ),
                            RouteResolutionReason::PrincipalTableUnavailable => tracing::warn!(
                                target: "nrr::routes",
                                msg_key = "principal-routes-unresolved-table",
                                trigger,
                                "a user's routing table is unavailable; some routes were not installed",
                            ),
                        }
                    }
                }
                if routes.added > 0 || routes.removed > 0 {
                    tracing::info!(
                        target: "nrr::routes",
                        msg_key = "system-routes-reconciled",
                        trigger,
                        added = routes.added,
                        removed = routes.removed,
                        "system routes reconciled",
                    );
                }
            }
            // Every pass, never once: a user whose settings ask for more
            // protection than this platform can arm must not have that fact
            // scroll out of the log.
            if !unprotected.is_empty() {
                tracing::warn!(
                    target: "nrr::enforcement",
                    msg_key = "principal-blanket-block-not-armed",
                    trigger,
                    principals = ?unprotected,
                    "the blanket block these settings ask for is NOT armed: traffic outside the routing rules is not blocked. The pass logs the reason when it decides",
                );
            }
            // Loud when the set of plans changed, quiet on the identical
            // re-apply that follows every ten seconds: a warning repeated
            // forever is one an operator learns to scroll past.
            // A note about one user's rule names their program: `sid` files it
            // as theirs, not every reader's.
            for note in &report.notes {
                let sid = note.principal.as_deref();
                if *changed {
                    tracing::warn!(
                        target: "nrr::enforcement",
                        msg_key = "principal-rule-not-enforced-as-written",
                        trigger,
                        sid,
                        note = %note.text,
                        "rule not enforced as written",
                    );
                } else {
                    tracing::debug!(target: "nrr::enforcement", trigger, sid, note = %note.text, "rule not enforced as written");
                }
            }
            // Only a CHANGE is worth a line at info: re-applying the same policy
            // every ten seconds would otherwise bury the events that matter
            // under identical entries.
            if *changed {
                tracing::info!(
                    target: "nrr::enforcement",
                    msg_key = "policy-applied",
                    trigger,
                    principals = ?principals,
                    principal_count = principals.len(),
                    applied = report.applied,
                    skipped = report.skipped,
                    filter_observation = ?filter_observation,
                    guarded,
                    change = delta.as_deref().unwrap_or("first pass"),
                    "filter enforcement pass completed for the principals present",
                );
            } else {
                tracing::debug!(
                    target: "nrr::enforcement",
                    trigger,
                    applied = report.applied,
                    skipped = report.skipped,
                    filter_observation = ?filter_observation,
                    "unchanged filter enforcement pass completed",
                );
            }
        }
        CycleOutcome::Unchanged => tracing::trace!(
            target: "nrr::enforcement",
            trigger,
            "policy inputs unchanged; pass skipped",
        ),
        CycleOutcome::AuthorityUnavailable { reason } => tracing::warn!(
            target: "nrr::enforcement",
            msg_key = "principal-authority-unavailable",
            trigger,
            authority,
            reason = %reason,
            "could not determine who is logged in; policy left exactly as it was (this is NOT the same as nobody being present)",
        ),
        CycleOutcome::EnforcementFailed { reason, persistent } => tracing::error!(
            target: "nrr::enforcement",
            msg_key = "principal-enforcement-failed",
            trigger,
            reason = %reason,
            persistent,
            "policy could NOT be applied — the rules on file are not in effect",
        ),
        // Already logged at error when it was refused; once per tick is noise.
        CycleOutcome::RefusalStands { reason } => tracing::debug!(
            target: "nrr::enforcement",
            trigger,
            reason = %reason,
            "the same plans were refused before; waiting for a change to try again",
        ),
        CycleOutcome::Stopped => tracing::info!(
            target: "nrr::enforcement",
            msg_key = "principal-policy-removed-on-stop",
            trigger,
            "policy was removed on stop; this pass installed nothing",
        ),
    }
}

impl PrincipalEnforcementCycle {
    /// An address cached while the tunnel was up would carry a rule host over
    /// the main link once it is down (an address the census spared is not
    /// blocked), and a refusal cached while it was down would outlive it.
    fn flush_os_dns_cache(&self) {
        let Some(control) = self.dns_cache_control.as_ref() else {
            return;
        };
        if let Err(e) = control.flush_resolver_cache() {
            tracing::warn!(
                target: "nrr::enforcement",
                msg_key = "persid-posture-dns-flush-link-edge-failed",
                error = %e,
                "OS DNS resolver cache flush failed as the additional link went down or came back — cached answers outlive the change until their TTL expires",
            );
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn unresolved_routes_are_not_reported_as_landed() {
        let outcome = CycleOutcome::Applied {
            principals: Vec::new(),
            report: nrr_platform_api::enforcement::ApplyReport::default(),
            changed: true,
            delta: None,
            unprotected: Vec::new(),
            guarded: 0,
            routes: Some(Box::new(crate::route_apply::RouteApplyReport {
                unresolved: vec!["private-principal-1001".into()],
                ..Default::default()
            })),
            held_back: Vec::new(),
            book_inputs: Vec::new(),
            filter_observation: nrr_platform_api::enforcement::FilterApplyObservation::Unreported,
        };
        let reason = outcome
            .landed()
            .expect_err("filters alone are not a complete policy");
        assert!(!reason.contains("private-principal-1001"), "{reason}");
    }

    #[test]
    fn a_pass_with_failed_routes_does_not_land() {
        let outcome = |failure: Option<&str>| super::CycleOutcome::Applied {
            principals: Vec::new(),
            report: nrr_platform_api::enforcement::ApplyReport::default(),
            changed: true,
            delta: None,
            unprotected: Vec::new(),
            guarded: 0,
            routes: Some(Box::new(crate::route_apply::RouteApplyReport {
                failure: failure.map(str::to_owned),
                ..Default::default()
            })),
            held_back: Vec::new(),
            book_inputs: Vec::new(),
            filter_observation: nrr_platform_api::enforcement::FilterApplyObservation::Unreported,
        };
        assert_eq!(outcome(None).landed(), Ok(()));
        let err = outcome(Some("no gateway"))
            .landed()
            .expect_err("half a policy");
        assert!(err.contains("no gateway"), "{err}");
    }

    /// Coverage was announced on every pass whose plans changed, and another
    /// user's rule edit changes the plans: the same "not in force yet" card
    /// came back for this user each time somebody else saved a rule.
    #[test]
    fn a_coverage_notice_is_published_on_its_change_only() {
        use nrr_shared::ipc_payloads::StatusUpdateEvent;

        let bus = std::sync::Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let user = bus.subscribe_as("gui-a".into(), Some("S-1-A".into()), Some(0));
        let cycle = PrincipalEnforcementCycle::new(
            std::sync::Arc::new(ScriptedPrincipals {
                answer: Some(Vec::new()),
            }),
            std::sync::Arc::new(PlanEveryone {
                without_policy: Vec::new(),
            }),
            std::sync::Arc::new(RecordingEnforcer::new(false)),
        )
        .with_events(std::sync::Arc::clone(&bus));
        let unarmed = |sub: &str| {
            bus.peek_pending_for(sub, 64)
                .iter()
                .filter(|e| {
                    matches!(
                        &e.event,
                        StatusUpdateEvent::ProtectionCoverageChanged { reason }
                            if reason == "blanket-block-not-armed"
                    )
                })
                .count()
        };
        let none = std::collections::BTreeMap::new();
        let unprotected = vec!["S-1-A".to_string()];

        cycle.notify_coverage(&unprotected, &none);
        cycle.notify_coverage(&unprotected, &none);
        assert_eq!(unarmed(&user.subscription_id), 1, "the same state twice");

        cycle.notify_coverage(&[], &none);
        cycle.notify_coverage(&unprotected, &none);
        assert_eq!(unarmed(&user.subscription_id), 2, "unarmed again is news");
    }

    /// The packet layer carries no user context, so a cut one principal asks
    /// for lands on everyone. Before this the others just lost ICMP and IPv6
    /// with nothing to explain it.
    #[test]
    fn a_machine_wide_cut_is_announced_to_the_principals_who_did_not_ask_for_it() {
        use nrr_platform_api::enforcement::{Coverage, Verdict};
        use nrr_shared::ipc_payloads::StatusUpdateEvent;

        let bus = std::sync::Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
        let asked = bus.subscribe_as("gui-a".into(), Some("S-1-A".into()), Some(0));
        let bystander = bus.subscribe_as("gui-b".into(), Some("S-1-B".into()), Some(0));

        let mut wants = std::collections::BTreeMap::new();
        wants.insert("S-1-A".to_string(), true);
        wants.insert("S-1-B".to_string(), false);

        let cycle = PrincipalEnforcementCycle::new(
            std::sync::Arc::new(ScriptedPrincipals {
                answer: Some(Vec::new()),
            }),
            std::sync::Arc::new(PlanEveryone {
                without_policy: Vec::new(),
            }),
            std::sync::Arc::new(RecordingEnforcer::new(false)),
        )
        .with_events(std::sync::Arc::clone(&bus));
        cycle.notify_coverage(&[], &wants);

        let for_asker = bus.peek_pending_for(&asked.subscription_id, 8);
        assert!(
            for_asker.is_empty(),
            "the principal who asked for the cut needs no notice",
        );
        let for_bystander = bus.peek_pending_for(&bystander.subscription_id, 8);
        // Where the OS scopes every protocol per user, nobody else is cut.
        let machine_wide = !nrr_platform_api::enforcement::EnforcementCapabilities::current()
            .per_user_all_protocol_scoping;
        assert_eq!(
            for_bystander.iter().any(|e| matches!(
                &e.event,
                StatusUpdateEvent::ProtectionCoverageChanged { reason }
                    if reason == "machine-wide-cut-by-another-user"
            )),
            machine_wide,
            "the bystander is told exactly when the cut is machine-wide: {for_bystander:?}",
        );

        // A plan that blocks only at the connect layer is per-principal and
        // announces nothing.
        let ale_only = EnforcementPlan {
            principal: nrr_platform_api::enforcement::UserPrincipal::from_windows_sid("S-1-A")
                .expect("sid"),
            flows: vec![nrr_platform_api::enforcement::FlowRule {
                verdict: Verdict::Block,
                precedence: nrr_platform_api::enforcement::Precedence {
                    class: nrr_platform_api::enforcement::PrecedenceClass::CatchAllBlock,
                    ordinal: 0,
                },
                flow: nrr_platform_api::enforcement::FlowMatch {
                    dst: nrr_platform_api::enforcement::DstMatch::Any,
                    dst_port: None,
                    protocol: None,
                },
                principal: nrr_platform_api::enforcement::PrincipalScope::Machine,
                app: nrr_platform_api::enforcement::AppScope::Any,
                egress: nrr_platform_api::enforcement::EgressConstraint::Any,
                coverage: Coverage::ConnectOnly,
                observed_by_program: false,
            }],
            routes: Vec::new(),
            policy_rules: Vec::new(),
        };
        assert!(!plan_cuts_machine_wide(&ale_only, false));

        // Where every packet rule carries its owner, nobody else loses anything.
        let mut all_packets = ale_only;
        all_packets.flows[0].coverage = Coverage::AllPackets;
        assert!(plan_cuts_machine_wide(&all_packets, false));
        assert!(!plan_cuts_machine_wide(&all_packets, true));
    }
    use super::*;
    use nrr_platform_api::active_principals::ActivePrincipalError;

    /// The watchdog reads this; a failed pass still proves the loop turns.
    #[test]
    fn every_finished_pass_refreshes_the_heartbeat() {
        let cycle = PrincipalEnforcementCycle::new(
            std::sync::Arc::new(ScriptedPrincipals { answer: None }),
            std::sync::Arc::new(PlanEveryone {
                without_policy: Vec::new(),
            }),
            std::sync::Arc::new(RecordingEnforcer::new(false)),
        );
        assert!(
            cycle.last_pass_epoch_secs() > 0,
            "construction starts the clock"
        );
        cycle.last_pass_at.store(0, Ordering::Relaxed);
        assert!(matches!(
            cycle.tick(),
            CycleOutcome::AuthorityUnavailable { .. }
        ));
        assert!(cycle.last_pass_epoch_secs() > 0);
    }
    use nrr_platform_api::enforcement::EnforcementFailure;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ScriptedPrincipals {
        answer: Option<Vec<UserPrincipal>>,
    }
    impl ActivePrincipalSource for ScriptedPrincipals {
        fn active_principals(&self) -> Result<Vec<UserPrincipal>, ActivePrincipalError> {
            self.answer
                .clone()
                .ok_or_else(|| ActivePrincipalError::new("loginctl is not available"))
        }
        fn authority(&self) -> &'static str {
            "scripted"
        }
    }

    /// Every principal gets a present-but-empty plan, except those listed as
    /// having no stored policy at all.
    struct PlanEveryone {
        without_policy: Vec<String>,
    }
    impl PrincipalPlanSource for PlanEveryone {
        fn plan_for(
            &self,
            principal: &UserPrincipal,
            _availability: ChannelAvailability,
        ) -> Option<PlannedPolicy> {
            if self
                .without_policy
                .iter()
                .any(|p| p == principal.as_stored())
            {
                return None;
            }
            Some(PlannedPolicy {
                plan: EnforcementPlan {
                    principal: principal.clone(),
                    flows: Vec::new(),
                    routes: Vec::new(),
                    policy_rules: Vec::new(),
                },
                protection_complete: true,
                fail_closed_blocks: 0,
                guard_holding: false,
                book_input: None,
            })
        }
    }

    struct RecordingEnforcer {
        calls: Mutex<Vec<Vec<String>>>,
        /// `Some` = every call is refused this way.
        fail: Mutex<Option<EnforcementFailure>>,
        /// How many passes are inside `enforce` right now, and how often that
        /// was more than one.
        inside: AtomicUsize,
        overlaps: AtomicUsize,
        teardowns: AtomicUsize,
        distrusts: AtomicUsize,
    }
    impl RecordingEnforcer {
        fn new(fail: bool) -> Self {
            Self::refusing(fail.then(|| EnforcementFailure::transient("nft hung")))
        }
        fn refusing(fail: Option<EnforcementFailure>) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                fail: Mutex::new(fail),
                inside: AtomicUsize::new(0),
                overlaps: AtomicUsize::new(0),
                teardowns: AtomicUsize::new(0),
                distrusts: AtomicUsize::new(0),
            }
        }
        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }
    }
    impl PolicyEnforcer for RecordingEnforcer {
        fn enforce(&self, plans: &[EnforcementPlan]) -> Result<ApplyReport, EnforcementFailure> {
            if self.inside.fetch_add(1, Ordering::AcqRel) > 0 {
                self.overlaps.fetch_add(1, Ordering::AcqRel);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            self.inside.fetch_sub(1, Ordering::AcqRel);
            self.calls.lock().unwrap_or_else(|p| p.into_inner()).push(
                plans
                    .iter()
                    .map(|p| p.principal.as_stored().to_owned())
                    .collect(),
            );
            if let Some(failure) = self.fail.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                return Err(failure);
            }
            Ok(ApplyReport {
                applied: plans.len(),
                skipped: 0,
                failed: 0,
                notes: Vec::new(),
            })
        }
        fn channel_availability(&self, _principal: &UserPrincipal) -> ChannelAvailability {
            ChannelAvailability {
                primary: true,
                secondary: true,
            }
        }

        fn teardown(&self) -> Result<(), EnforcementFailure> {
            self.teardowns.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }

        fn distrust_installed(&self) {
            self.distrusts.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn cycle(
        answer: Option<Vec<UserPrincipal>>,
        without_policy: Vec<String>,
        enforcer: Arc<RecordingEnforcer>,
    ) -> PrincipalEnforcementCycle {
        PrincipalEnforcementCycle::new(
            Arc::new(ScriptedPrincipals { answer }),
            Arc::new(PlanEveryone { without_policy }),
            enforcer,
        )
    }

    fn uid(n: u32) -> UserPrincipal {
        UserPrincipal::from_linux_uid(n)
    }

    #[test]
    fn filter_activity_and_partial_counts_travel_from_the_same_enforcement_call() {
        use nrr_platform_api::enforcement::{EnforcementFailure, ObservedApplyReport};
        #[derive(Default)]
        struct Observing {
            legacy_calls: AtomicUsize,
            observed_calls: AtomicUsize,
        }
        impl PolicyEnforcer for Observing {
            fn enforce(&self, _: &[EnforcementPlan]) -> Result<ApplyReport, EnforcementFailure> {
                self.legacy_calls.fetch_add(1, Ordering::SeqCst);
                Ok(ApplyReport::default())
            }
            fn enforce_observed(
                &self,
                _: &[EnforcementPlan],
            ) -> Result<ObservedApplyReport, EnforcementFailure> {
                self.observed_calls.fetch_add(1, Ordering::SeqCst);
                Ok(ObservedApplyReport {
                    report: ApplyReport {
                        applied: 7,
                        skipped: 1,
                        ..Default::default()
                    },
                    observation: FilterApplyObservation::RuleCountMatched,
                })
            }
            fn channel_availability(&self, _: &UserPrincipal) -> ChannelAvailability {
                ChannelAvailability {
                    primary: true,
                    secondary: true,
                }
            }
            fn teardown(&self) -> Result<(), EnforcementFailure> {
                Ok(())
            }
        }
        let enforcer = Arc::new(Observing::default());
        let c = PrincipalEnforcementCycle::new(
            Arc::new(ScriptedPrincipals {
                answer: Some(vec![uid(1000)]),
            }),
            Arc::new(PlanEveryone {
                without_policy: Vec::new(),
            }),
            Arc::clone(&enforcer) as Arc<dyn PolicyEnforcer>,
        );
        let CycleOutcome::Applied {
            filter_observation,
            report,
            ..
        } = c.tick()
        else {
            panic!("applied")
        };
        assert_eq!(filter_observation, FilterApplyObservation::RuleCountMatched);
        assert_eq!((report.applied, report.skipped), (7, 1));
        assert_eq!(enforcer.legacy_calls.load(Ordering::SeqCst), 0);
        assert_eq!(enforcer.observed_calls.load(Ordering::SeqCst), 1);

        // Counts from a legacy adapter must not invent a mechanism observation.
        let legacy = Arc::new(RecordingEnforcer::new(false));
        let legacy_cycle = cycle(Some(vec![uid(1001)]), Vec::new(), Arc::clone(&legacy));
        let CycleOutcome::Applied {
            filter_observation, ..
        } = legacy_cycle.tick()
        else {
            panic!("legacy apply")
        };
        assert_eq!(filter_observation, FilterApplyObservation::Unreported);
        assert_eq!(
            legacy.calls().len(),
            1,
            "the default port must invoke the legacy adapter once"
        );
    }

    #[test]
    fn a_pass_reports_the_book_it_planned_not_a_later_read() {
        use crate::per_sid_orchestrator::BookSource;
        struct ChangingBook(Arc<AtomicUsize>);
        impl PrincipalPlanSource for ChangingBook {
            fn plan_for(
                &self,
                principal: &UserPrincipal,
                availability: ChannelAvailability,
            ) -> Option<PlannedPolicy> {
                let mut planned = PlanEveryone {
                    without_policy: Vec::new(),
                }
                .plan_for(principal, availability)?;
                let generation = self.0.fetch_add(1, Ordering::SeqCst) as u64;
                planned.book_input = Some(Box::new(PolicyBookInput {
                    consumer: principal.as_stored().to_owned(),
                    source: BookSource::Applying {
                        owner: "baseline-owner".into(),
                        generation,
                        activation: None,
                    },
                    decode_generation: generation,
                }));
                Some(planned)
            }
        }
        let reads = Arc::new(AtomicUsize::new(1));
        let c = PrincipalEnforcementCycle::new(
            Arc::new(ScriptedPrincipals {
                answer: Some(vec![uid(1000)]),
            }),
            Arc::new(ChangingBook(Arc::clone(&reads))),
            Arc::new(RecordingEnforcer::new(false)),
        );
        let CycleOutcome::Applied { book_inputs, .. } = c.tick() else {
            panic!("applied")
        };
        assert_eq!(
            book_inputs,
            vec![PolicyBookInput {
                consumer: uid(1000).as_stored().to_owned(),
                source: BookSource::Applying {
                    owner: "baseline-owner".into(),
                    generation: 1,
                    activation: None,
                },
                decode_generation: 1,
            }]
        );
        assert_eq!(
            reads.load(Ordering::SeqCst),
            2,
            "origin must travel with the first read, never be queried again"
        );
    }

    /// Records what it was asked to check, refuses every check when told to,
    /// and counts installs, which a check must never cause.
    #[derive(Default)]
    struct CheckingEnforcer {
        refuse: bool,
        times_out: bool,
        checked: Mutex<Vec<Vec<String>>>,
        enforced: AtomicUsize,
    }
    impl PolicyEnforcer for CheckingEnforcer {
        fn enforce(&self, _plans: &[EnforcementPlan]) -> Result<ApplyReport, EnforcementFailure> {
            self.enforced.fetch_add(1, Ordering::AcqRel);
            Ok(ApplyReport {
                applied: 0,
                skipped: 0,
                failed: 0,
                notes: Vec::new(),
            })
        }
        fn check(&self, plans: &[EnforcementPlan]) -> Result<(), EnforcementFailure> {
            self.checked.lock().unwrap_or_else(|p| p.into_inner()).push(
                plans
                    .iter()
                    .map(|p| p.principal.as_stored().to_owned())
                    .collect(),
            );
            if self.refuse {
                return Err(EnforcementFailure::persistent(
                    "nft refused the ruleset: Invalid argument",
                ));
            }
            if self.times_out {
                return Err(EnforcementFailure::transient(
                    "nft --check did not answer in time",
                ));
            }
            Ok(())
        }
        fn channel_availability(&self, _principal: &UserPrincipal) -> ChannelAvailability {
            ChannelAvailability {
                primary: true,
                secondary: true,
            }
        }
        fn teardown(&self) -> Result<(), EnforcementFailure> {
            Ok(())
        }
    }

    fn checking_cycle(
        answer: Option<Vec<UserPrincipal>>,
        without_policy: Vec<String>,
        enforcer: Arc<CheckingEnforcer>,
    ) -> PrincipalEnforcementCycle {
        PrincipalEnforcementCycle::new(
            Arc::new(ScriptedPrincipals { answer }),
            Arc::new(PlanEveryone { without_policy }),
            enforcer,
        )
    }

    /// Another user's rules can never refuse this one's change, and a check
    /// installs nothing.
    #[test]
    fn a_check_plans_only_the_named_principal_and_installs_nothing() {
        let enforcer = Arc::new(CheckingEnforcer::default());
        let c = checking_cycle(
            Some(vec![uid(1000), uid(1001)]),
            Vec::new(),
            Arc::clone(&enforcer),
        );

        c.check_for(uid(1001).as_stored()).expect("accepted");
        assert_eq!(
            *enforcer.checked.lock().expect("checked"),
            vec![vec![uid(1001).as_stored().to_owned()]]
        );
        assert_eq!(enforcer.enforced.load(Ordering::Acquire), 0);
    }

    #[test]
    fn a_refused_check_carries_the_platform_s_reason_and_installs_nothing() {
        let enforcer = Arc::new(CheckingEnforcer {
            refuse: true,
            ..CheckingEnforcer::default()
        });
        let c = checking_cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));

        let reason = c.check_for(uid(1000).as_stored()).expect_err("refused");
        assert!(reason.contains("Invalid argument"), "{reason}");
        assert_eq!(enforcer.enforced.load(Ordering::Acquire), 0);
    }

    /// A check that never answered is not one that passed: under the strict
    /// policy the revision is refused rather than applied unchecked.
    #[test]
    fn a_check_that_times_out_refuses_the_change() {
        let enforcer = Arc::new(CheckingEnforcer {
            times_out: true,
            ..CheckingEnforcer::default()
        });
        let c = checking_cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));

        let reason = c.check_for(uid(1000).as_stored()).expect_err("refused");
        assert!(reason.contains("did not answer"), "{reason}");
        assert_eq!(enforcer.enforced.load(Ordering::Acquire), 0);
    }

    /// A pass would plan nothing for them either.
    #[test]
    fn someone_absent_or_without_policy_has_nothing_to_check() {
        let enforcer = Arc::new(CheckingEnforcer {
            refuse: true,
            ..CheckingEnforcer::default()
        });
        let c = checking_cycle(
            Some(vec![uid(1000)]),
            vec![uid(1000).as_stored().to_owned()],
            Arc::clone(&enforcer),
        );

        c.check_for(uid(1000).as_stored()).expect("no policy");
        c.check_for(uid(1001).as_stored()).expect("absent");
        assert!(enforcer.checked.lock().expect("checked").is_empty());
    }

    /// An authority that cannot answer is not a check that passed.
    #[test]
    fn an_unreadable_authority_refuses_the_check_and_serves_nobody() {
        let enforcer = Arc::new(CheckingEnforcer::default());
        let c = checking_cycle(None, Vec::new(), Arc::clone(&enforcer));

        assert!(c.check_for(uid(1000).as_stored()).is_err());
        assert!(c.present_stored().is_empty());
        let present = checking_cycle(Some(vec![uid(1000)]), Vec::new(), enforcer);
        assert_eq!(present.present_stored(), vec![uid(1000).as_stored()]);
    }

    /// The load-bearing distinction: a failed query is not "nobody". Applying an
    /// empty set here would strip every user's routing because the authority was
    /// unreachable for one tick.
    #[test]
    fn an_unreadable_authority_leaves_the_platform_untouched() {
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(None, Vec::new(), Arc::clone(&enforcer));

        assert!(matches!(
            c.tick(),
            CycleOutcome::AuthorityUnavailable { .. }
        ));
        assert!(
            enforcer.calls().is_empty(),
            "the enforcer must not be called at all when we do not know who is present",
        );
    }

    /// Nobody logged in IS an instruction — the empty set is applied, which is
    /// how the last user's policy comes down when they log out.
    #[test]
    fn nobody_present_applies_an_empty_set() {
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(Some(Vec::new()), Vec::new(), Arc::clone(&enforcer));

        assert!(matches!(c.tick(), CycleOutcome::Applied { .. }));
        assert_eq!(enforcer.calls(), vec![Vec::<String>::new()]);
    }

    /// Both users' plans reach the platform in ONE call. Two calls would let the
    /// second replace the first wherever the mechanism owns a shared object —
    /// which is exactly what an nftables table is.
    #[test]
    fn every_active_principal_is_enforced_in_a_single_pass() {
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(
            Some(vec![uid(1000), uid(1001)]),
            Vec::new(),
            Arc::clone(&enforcer),
        );

        c.tick();
        assert_eq!(
            enforcer.calls(),
            vec![vec!["unix:uid:1000".to_owned(), "unix:uid:1001".to_owned()]],
        );
    }

    /// A user with no stored policy is skipped without taking the others down.
    #[test]
    fn a_principal_without_policy_does_not_stop_the_others() {
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(
            Some(vec![uid(1000), uid(1001)]),
            vec!["unix:uid:1000".to_owned()],
            Arc::clone(&enforcer),
        );

        c.tick();
        assert_eq!(enforcer.calls(), vec![vec!["unix:uid:1001".to_owned()]]);
    }

    /// A pause removes one user's policy on the pass that reads the flag and
    /// leaves the others alone; a resume brings it back on the next one.
    #[test]
    fn a_paused_principal_is_left_out_of_the_pass_until_resumed() {
        let paused = Arc::new(Mutex::new(vec!["unix:uid:1000".to_owned()]));
        let read = Arc::clone(&paused);
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(
            Some(vec![uid(1000), uid(1001)]),
            Vec::new(),
            Arc::clone(&enforcer),
        )
        .with_paused_principals(Arc::new(move || {
            read.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }));

        assert!(matches!(
            c.tick(),
            CycleOutcome::Applied { ref principals, .. }
                if principals == &["unix:uid:1001".to_owned()]
        ));
        paused.lock().unwrap_or_else(|p| p.into_inner()).clear();
        c.tick();
        assert_eq!(
            enforcer.calls(),
            vec![
                vec!["unix:uid:1001".to_owned()],
                vec!["unix:uid:1000".to_owned(), "unix:uid:1001".to_owned()],
            ],
        );
    }

    /// Pausing is a change the skip-if-unchanged pass must see: the flag is
    /// not one of the pass inputs, so the active set itself carries it.
    #[test]
    fn a_pause_is_a_change_for_the_pass_that_skips_when_nothing_moved() {
        let paused = Arc::new(Mutex::new(Vec::<String>::new()));
        let read = Arc::clone(&paused);
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer))
            .with_pass_inputs(
                crate::pass_inputs::PassInputs::new().with_source("test", Arc::new(|| Some(1))),
            )
            .with_paused_principals(Arc::new(move || {
                read.lock().unwrap_or_else(|p| p.into_inner()).clone()
            }));

        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Applied { .. }
        ));
        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Unchanged
        ));
        paused
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("unix:uid:1000".to_owned());
        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Applied { ref principals, .. } if principals.is_empty()
        ));
        assert_eq!(enforcer.calls().len(), 2);
    }

    /// A paused user is still signed in: the resolver that listens for
    /// presence keeps serving them while their routing is off.
    #[test]
    fn a_paused_principal_still_counts_as_present() {
        use std::sync::atomic::AtomicUsize;
        let heard = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&heard);
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer))
            .with_paused_principals(Arc::new(|| vec!["unix:uid:1000".to_owned()]));
        c.set_presence_listener(Arc::new(move || {
            count.fetch_add(1, Ordering::AcqRel);
        }));

        c.tick();
        assert_eq!(enforcer.calls(), vec![Vec::<String>::new()]);
        assert_eq!(heard.load(Ordering::Acquire), 1);
    }

    /// Change detection drives the log, not the apply: the second tick still
    /// applies, because what a plan resolves to can change while the plan does
    /// not.
    #[test]
    fn an_unchanged_set_is_still_applied_but_reported_as_unchanged() {
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));

        assert!(matches!(
            c.tick(),
            CycleOutcome::Applied { changed: true, .. }
        ));
        assert!(matches!(
            c.tick(),
            CycleOutcome::Applied { changed: false, .. }
        ));
        assert_eq!(enforcer.calls().len(), 2);
    }

    /// An idle pass costs nothing once its inputs say nothing moved — but only
    /// a pass that may skip skips: the forced one (an apply the user asked for)
    /// always reaches the platform, and a moved input brings the pass back.
    #[test]
    fn a_pass_whose_inputs_did_not_move_is_skipped_unless_forced() {
        use std::sync::atomic::AtomicU64;
        let generation = Arc::new(AtomicU64::new(0));
        let source = Arc::clone(&generation);
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer)).with_pass_inputs(
            crate::pass_inputs::PassInputs::new().with_source(
                "test",
                Arc::new(move || Some(source.load(Ordering::Relaxed))),
            ),
        );

        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Applied { .. }
        ));
        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Unchanged
        ));
        assert_eq!(
            enforcer.calls().len(),
            1,
            "a skipped pass reached the platform"
        );

        assert!(
            matches!(c.tick(), CycleOutcome::Applied { .. }),
            "a forced pass skipped"
        );
        assert_eq!(enforcer.calls().len(), 2);

        generation.store(1, Ordering::Relaxed);
        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Applied { .. }
        ));
        assert_eq!(enforcer.calls().len(), 3);
    }

    /// Filters landing while the routes fail is not a settled pass: a failed
    /// route apply usually leaves the table as it was, so no input moves to
    /// bring the retry back before the periodic full pass.
    #[test]
    fn unresolved_routes_retry_on_the_next_tick_and_settle_only_after_recovery() {
        use nrr_platform_api::adapters::{AdapterInfo, IfOperStatus, InterfaceType};
        use nrr_platform_api::enforcement::{
            EgressBinding, EgressBindingSource, EgressRef, RouteIntent,
        };
        use std::sync::atomic::AtomicBool;

        struct OneRoute;
        impl PrincipalPlanSource for OneRoute {
            fn plan_for(
                &self,
                principal: &UserPrincipal,
                _: ChannelAvailability,
            ) -> Option<PlannedPolicy> {
                Some(PlannedPolicy {
                    plan: EnforcementPlan {
                        principal: principal.clone(),
                        flows: Vec::new(),
                        routes: vec![RouteIntent {
                            dst: nrr_platform_api::enforcement::DstMatch::HostV4(
                                [198, 51, 100, 4].into(),
                            ),
                            egress: EgressRef::Secondary,
                            metric: crate::route_codegen::SECONDARY_ROUTE_METRIC,
                            table: nrr_platform_api::RouteTableRef::Main,
                        }],
                        policy_rules: Vec::new(),
                    },
                    protection_complete: true,
                    fail_closed_blocks: 0,
                    guard_holding: false,
                    book_input: None,
                })
            }
        }
        struct Binding(Arc<AtomicBool>);
        impl EgressBindingSource for Binding {
            fn bindings_for(&self, _: &UserPrincipal) -> EgressBinding {
                EgressBinding {
                    primary: None,
                    secondary: self.0.load(Ordering::Acquire).then(|| "tun-test".into()),
                }
            }
        }
        let recovered = Arc::new(AtomicBool::new(false));
        let adapters = Arc::new(nrr_platform_api::adapters::MockAdapterEventSource::new());
        adapters
            .adapters
            .lock()
            .expect("adapters")
            .push(AdapterInfo {
                index: 7,
                adapter_name: "tun-test".into(),
                description: String::new(),
                friendly_name: "tun-test".into(),
                mac: None,
                interface_type: InterfaceType::Ethernet,
                oper_status: IfOperStatus::Up,
                ipv4_addresses: Vec::new(),
                ipv6_addresses: Vec::new(),
                gateways: Vec::new(),
            });
        let c = PrincipalEnforcementCycle::new(
            Arc::new(ScriptedPrincipals {
                answer: Some(vec![uid(1000)]),
            }),
            Arc::new(OneRoute),
            Arc::new(RecordingEnforcer::new(false)),
        )
        .with_routes(Arc::new(crate::route_apply::PlannedRouteApplier::new(
            Arc::new(nrr_platform_api::MockWindowsApi::new()),
            adapters,
            Arc::new(Binding(Arc::clone(&recovered))),
        )))
        .with_pass_inputs(
            crate::pass_inputs::PassInputs::new().with_source("test", Arc::new(|| Some(7))),
        );

        for _ in 0..2 {
            assert!(
                matches!(
                    c.tick_if_changed_logged("timer"),
                    CycleOutcome::Applied { routes: Some(ref r), .. } if !r.unresolved.is_empty()
                ),
                "a missing route must not be remembered as fully applied"
            );
        }
        recovered.store(true, Ordering::Release);
        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Applied { routes: Some(ref r), .. } if r.unresolved.is_empty() && r.failure.is_none()
        ));
        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Unchanged
        ));
    }

    #[test]
    fn a_pass_whose_routes_failed_is_not_remembered_as_settled() {
        use nrr_platform_api::adapters::{AdapterEventSource, AdapterInfo};
        use nrr_platform_api::enforcement::{EgressBinding, EgressBindingSource};
        use nrr_platform_api::error::PlatformError;
        use std::sync::atomic::AtomicBool;

        struct Adapters(Arc<AtomicBool>);
        impl AdapterEventSource for Adapters {
            fn enumerate_all(&self) -> Result<Vec<AdapterInfo>, PlatformError> {
                if self.0.load(Ordering::Acquire) {
                    Err(PlatformError::Transient {
                        operation: "enumerate",
                        detail: "busy".into(),
                    })
                } else {
                    Ok(Vec::new())
                }
            }
        }
        struct Unbound;
        impl EgressBindingSource for Unbound {
            fn bindings_for(&self, _: &UserPrincipal) -> EgressBinding {
                EgressBinding {
                    primary: None,
                    secondary: None,
                }
            }
        }

        let failing = Arc::new(AtomicBool::new(true));
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer))
            .with_routes(Arc::new(crate::route_apply::PlannedRouteApplier::new(
                Arc::new(nrr_platform_api::MockWindowsApi::new()),
                Arc::new(Adapters(Arc::clone(&failing))),
                Arc::new(Unbound),
            )))
            .with_pass_inputs(
                crate::pass_inputs::PassInputs::new().with_source("test", Arc::new(|| Some(7))),
            );

        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Applied { routes: Some(ref r), .. } if r.failure.is_some()
        ));
        assert!(
            !matches!(c.tick_if_changed_logged("timer"), CycleOutcome::Unchanged),
            "the route retry waited for the periodic full pass",
        );

        failing.store(false, Ordering::Release);
        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Applied { routes: Some(ref r), .. } if r.failure.is_none()
        ));
        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Unchanged
        ));
    }

    /// The change line has no principal, so every user may read it: it counts
    /// what changed and never names where anybody's traffic goes.
    #[test]
    fn the_change_line_counts_and_names_no_destination() {
        use nrr_platform_api::enforcement::{
            AppScope, Coverage, DstMatch, EgressConstraint, EgressRef, FlowMatch, FlowRule,
            Precedence, PrecedenceClass, PrincipalScope, RouteIntent, RouteTableRef, Verdict,
        };
        let host = |last: u8| FlowRule {
            verdict: Verdict::Permit,
            precedence: Precedence {
                class: PrecedenceClass::RouteRule(nrr_shared::RouteRole::Secondary),
                ordinal: 0,
            },
            flow: FlowMatch {
                dst: DstMatch::HostV4(std::net::Ipv4Addr::new(203, 0, 113, last)),
                dst_port: None,
                protocol: None,
            },
            principal: PrincipalScope::Machine,
            app: AppScope::Any,
            egress: EgressConstraint::Any,
            coverage: Coverage::ConnectOnly,
            observed_by_program: false,
        };
        let route = |last: u8| RouteIntent {
            dst: DstMatch::HostV4(std::net::Ipv4Addr::new(203, 0, 113, last)),
            egress: EgressRef::Secondary,
            metric: 1,
            table: RouteTableRef::Main,
        };
        let plan = |flows: Vec<FlowRule>, routes: Vec<RouteIntent>| EnforcementPlan {
            principal: uid(1000),
            flows,
            routes,
            policy_rules: Vec::new(),
        };
        let old = vec![plan(vec![host(1), host(2)], vec![route(1)])];
        let new = vec![plan(vec![host(2), host(3), host(4)], vec![route(3)])];

        let line = describe_change(&old, &new);
        assert_eq!(line, "#0: flows +2 -1, routes +1 -1");
        assert!(!line.contains("203.0.113"), "{line}");
    }

    /// The presence poll a consumer without a sign-in event relies on: told
    /// after a pass that finds somebody, never after one that finds nobody.
    #[test]
    fn the_presence_listener_hears_only_passes_that_find_somebody() {
        let heard = Arc::new(AtomicUsize::new(0));
        let listener = {
            let heard = Arc::clone(&heard);
            Arc::new(move || {
                heard.fetch_add(1, Ordering::AcqRel);
            })
        };
        let nobody = cycle(
            Some(Vec::new()),
            Vec::new(),
            Arc::new(RecordingEnforcer::new(false)),
        );
        nobody.set_presence_listener(listener.clone());
        nobody.tick();
        assert_eq!(heard.load(Ordering::Acquire), 0);

        let somebody = cycle(
            Some(vec![uid(1000)]),
            Vec::new(),
            Arc::new(RecordingEnforcer::new(false)),
        );
        somebody.set_presence_listener(listener);
        somebody.tick();
        assert_eq!(heard.load(Ordering::Acquire), 1);
    }

    /// A refused pass leaves nothing settled: the next one must try again
    /// rather than call the refused state applied.
    #[test]
    fn a_refused_pass_is_not_remembered_as_settled() {
        let enforcer = Arc::new(RecordingEnforcer::new(true));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer)).with_pass_inputs(
            crate::pass_inputs::PassInputs::new().with_source("test", Arc::new(|| Some(7))),
        );
        assert!(matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::EnforcementFailed { .. }
        ));
        assert!(!matches!(
            c.tick_if_changed_logged("timer"),
            CycleOutcome::Unchanged
        ));
    }

    /// A transient failure must not be remembered as applied, or the next tick
    /// would call it unchanged and quietly stop retrying.
    #[test]
    fn a_transient_failure_is_retried_on_the_next_tick() {
        let enforcer = Arc::new(RecordingEnforcer::new(true));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));

        for _ in 0..2 {
            assert!(matches!(
                c.tick(),
                CycleOutcome::EnforcementFailed {
                    persistent: false,
                    ..
                }
            ));
        }
        assert_eq!(enforcer.calls().len(), 2);
    }

    /// A refused pass used to be a log line only; the service kept reporting
    /// `Running` with nothing in force.
    #[test]
    fn a_refused_pass_degrades_apply_health_until_a_pass_succeeds() {
        use crate::health::{HealthAggregator, HealthComponent};
        use crate::state::{ServiceHealthSeverity, ServiceRuntimeState};

        let enforcer = Arc::new(RecordingEnforcer::new(true));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));
        let health = Arc::new(HealthAggregator::new());
        health.clear_lifecycle_override();
        health.record_initial(HealthComponent::Storage, ServiceHealthSeverity::Ok, "ok");
        c.set_health(Arc::clone(&health));
        let apply = |health: &HealthAggregator| {
            health
                .snapshot()
                .components
                .into_iter()
                .find(|component| component.component == HealthComponent::Apply)
                .map(|component| component.severity)
        };

        c.tick_if_changed_logged("timer");
        assert_eq!(apply(&health), Some(ServiceHealthSeverity::Degraded));
        assert_eq!(health.snapshot().state, ServiceRuntimeState::Degraded);

        *enforcer.fail.lock().unwrap_or_else(|p| p.into_inner()) = None;
        c.tick_if_changed_logged("timer");
        assert_eq!(apply(&health), None);
        assert_eq!(health.snapshot().state, ServiceRuntimeState::Running);
    }

    /// Handing the same plans to a platform that refused them for good only
    /// spawns the same refusal every tick.
    #[test]
    fn a_persistent_refusal_waits_for_the_plans_to_change() {
        let enforcer = Arc::new(RecordingEnforcer::refusing(Some(
            EnforcementFailure::persistent("nft refused the ruleset"),
        )));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));

        assert!(matches!(
            c.tick(),
            CycleOutcome::EnforcementFailed {
                persistent: true,
                ..
            }
        ));
        assert!(matches!(
            c.tick(),
            CycleOutcome::RefusalStands { reason } if reason == "nft refused the ruleset"
        ));
        assert_eq!(enforcer.calls().len(), 1);

        // A second user arriving changes the plans: that is worth an attempt.
        let c2 = PrincipalEnforcementCycle {
            principals: Arc::new(ScriptedPrincipals {
                answer: Some(vec![uid(1000), uid(1001)]),
            }),
            ..c
        };
        assert!(matches!(c2.tick(), CycleOutcome::EnforcementFailed { .. }));
        assert_eq!(enforcer.calls().len(), 2);
    }

    /// An explicit apply may follow a fix the plans cannot show (a package
    /// installed, a privilege granted); a success clears the refusal.
    #[test]
    fn a_requested_retry_hands_refused_plans_over_again() {
        let enforcer = Arc::new(RecordingEnforcer::refusing(Some(
            EnforcementFailure::persistent("not permitted"),
        )));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));
        c.tick();
        assert!(matches!(c.tick(), CycleOutcome::RefusalStands { .. }));

        *enforcer.fail.lock().unwrap_or_else(|p| p.into_inner()) = None;
        assert_eq!(enforcer.distrusts.load(Ordering::Acquire), 0);
        c.request_retry();
        // The platform must re-check what it installed, not trust a cache.
        assert_eq!(enforcer.distrusts.load(Ordering::Acquire), 1);
        assert!(matches!(c.tick(), CycleOutcome::Applied { .. }));
        assert!(matches!(c.tick(), CycleOutcome::Applied { .. }));
        assert_eq!(enforcer.calls().len(), 3);
    }

    /// Three callers drive this cycle. Two of them planning against different
    /// moments and applying in the wrong order would leave the kernel holding
    /// the older view — the failure that has no symptom until traffic leaks.
    #[test]
    fn passes_never_overlap() {
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = Arc::new(cycle(
            Some(vec![uid(1000)]),
            Vec::new(),
            Arc::clone(&enforcer),
        ));

        let threads: Vec<_> = (0..3)
            .map(|_| {
                let c = Arc::clone(&c);
                std::thread::spawn(move || {
                    for _ in 0..4 {
                        c.tick();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("pass thread panicked");
        }

        assert_eq!(enforcer.overlaps.load(Ordering::Acquire), 0);
        assert_eq!(enforcer.calls().len(), 12);
    }

    /// A pass that puts a destination under a rule breaks the owner's
    /// connections to it; the identical re-apply that follows reads nothing.
    #[test]
    fn a_pass_that_steers_a_new_destination_tears_down_its_connections() {
        use nrr_platform_api::enforcement::{
            AppScope, Coverage, DstMatch, EgressConstraint, FlowMatch, FlowRule, Precedence,
            PrecedenceClass, PrincipalScope, Verdict,
        };
        use nrr_platform_api::fake_ip::stale_flows::{
            EstablishedFlow, MockStaleFlowReset, StaleFlowReset,
        };

        struct PlanOneHost;
        impl PrincipalPlanSource for PlanOneHost {
            fn plan_for(
                &self,
                principal: &UserPrincipal,
                _availability: ChannelAvailability,
            ) -> Option<PlannedPolicy> {
                let host = std::net::Ipv4Addr::new(203, 0, 113, 5);
                Some(PlannedPolicy {
                    plan: EnforcementPlan {
                        principal: principal.clone(),
                        flows: vec![FlowRule {
                            verdict: Verdict::Permit,
                            precedence: Precedence {
                                class: PrecedenceClass::RouteRule(nrr_shared::RouteRole::Secondary),
                                ordinal: 0,
                            },
                            flow: FlowMatch {
                                dst: DstMatch::HostV4(host),
                                dst_port: None,
                                protocol: None,
                            },
                            principal: PrincipalScope::User(principal.clone()),
                            app: AppScope::Any,
                            egress: EgressConstraint::Any,
                            coverage: Coverage::ConnectOnly,
                            observed_by_program: false,
                        }],
                        routes: Vec::new(),
                        policy_rules: Vec::new(),
                    },
                    protection_complete: true,
                    fail_closed_blocks: 0,
                    guard_holding: false,
                    book_input: None,
                })
            }
        }

        let mock = Arc::new(MockStaleFlowReset::new());
        let mine = EstablishedFlow {
            local: std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::new(192, 0, 2, 1),
                50_000,
            )),
            remote: std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::new(203, 0, 113, 5),
                443,
            )),
            owner: Some(uid(1000).as_stored().to_owned()),
            pid: None,
            image: None,
        };
        mock.set_flows(vec![mine.clone()]);
        let c = PrincipalEnforcementCycle::new(
            Arc::new(ScriptedPrincipals {
                answer: Some(vec![uid(1000)]),
            }),
            Arc::new(PlanOneHost),
            Arc::new(RecordingEnforcer::new(false)),
        )
        .with_flow_reset(Arc::new(crate::plan_flow_reset::PlanFlowReset::new(
            Arc::clone(&mock) as Arc<dyn StaleFlowReset>,
            Arc::new(crate::fqdn_cache_lookup::MockFqdnCacheLookup::new()),
        )));

        assert!(matches!(c.tick(), CycleOutcome::Applied { .. }));
        assert_eq!(mock.reset_flows(), vec![mine]);
        let read = mock.queried().len();
        c.tick();
        assert_eq!(mock.queried().len(), read);
    }

    /// Teardown removes the policy, and a task released after the stop drain
    /// must not put it back: a stopped service whose filters are still in the
    /// kernel is a machine nobody is maintaining.
    #[test]
    fn teardown_removes_the_policy_and_no_later_pass_reinstates_it() {
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));

        c.tick();
        c.teardown().expect("teardown");
        assert_eq!(enforcer.teardowns.load(Ordering::Acquire), 1);

        assert!(matches!(c.tick(), CycleOutcome::Stopped));
        assert_eq!(enforcer.calls().len(), 1);
    }

    /// A machine shutdown keeps the policy in the kernel to the end: the stop
    /// latches the cycle and removes nothing.
    #[test]
    fn a_machine_shutdown_latches_the_cycle_and_removes_nothing() {
        use crate::lifecycle_matrix::{stop_plan, LifecycleInputs, StopReason};
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let c = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));
        c.tick();

        c.teardown_with(stop_plan(
            StopReason::MachineShutdown,
            LifecycleInputs::default(),
        ))
        .expect("teardown");
        assert_eq!(enforcer.teardowns.load(Ordering::Acquire), 0);
        assert!(matches!(c.tick(), CycleOutcome::Stopped));

        let plain = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));
        plain
            .teardown_with(stop_plan(
                StopReason::ServiceStop,
                LifecycleInputs::default(),
            ))
            .expect("teardown");
        assert_eq!(enforcer.teardowns.load(Ordering::Acquire), 1);
    }

    /// A book that cannot be read keeps the principal's last plan in force
    /// and leaves the pass unsettled, so the next tick asks again.
    #[test]
    fn an_unreadable_book_keeps_the_last_plan_and_never_settles() {
        use std::sync::atomic::AtomicBool;
        struct Flaky {
            inner: Arc<dyn PrincipalPlanSource>,
            unreadable: AtomicBool,
        }
        impl PrincipalPlanSource for Flaky {
            fn plan_for(
                &self,
                principal: &UserPrincipal,
                availability: ChannelAvailability,
            ) -> Option<PlannedPolicy> {
                self.inner.plan_for(principal, availability)
            }
            fn plan_read_for(
                &self,
                principal: &UserPrincipal,
                availability: ChannelAvailability,
            ) -> PlanRead {
                if self.unreadable.load(Ordering::Acquire) {
                    return PlanRead::Unreadable("damaged row".to_owned());
                }
                self.inner.plan_read_for(principal, availability)
            }
        }
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let readable = cycle(Some(vec![uid(1000)]), Vec::new(), Arc::clone(&enforcer));
        let first = readable.tick();
        assert!(matches!(first, CycleOutcome::Applied { .. }), "{first:?}");
        let applied_once = enforcer.calls();
        assert_eq!(applied_once.len(), 1);

        // Nothing applied yet: the pass changes nothing at all.
        let flaky = Arc::new(Flaky {
            inner: Arc::new(PlanEveryone {
                without_policy: Vec::new(),
            }),
            unreadable: AtomicBool::new(true),
        });
        let fresh = PrincipalEnforcementCycle::new(
            Arc::new(ScriptedPrincipals {
                answer: Some(vec![uid(1000)]),
            }),
            Arc::clone(&flaky) as Arc<dyn PrincipalPlanSource>,
            Arc::clone(&enforcer) as Arc<dyn PolicyEnforcer>,
        );
        assert!(
            matches!(
                fresh.tick(),
                CycleOutcome::EnforcementFailed {
                    persistent: false,
                    ..
                }
            ),
            "no previous plan to keep: the pass must not apply an empty set"
        );
        assert_eq!(enforcer.calls().len(), 1, "nothing was applied");

        // Once applied, the last plan is carried while the book is unreadable.
        flaky.unreadable.store(false, Ordering::Release);
        assert!(matches!(fresh.tick(), CycleOutcome::Applied { .. }));
        let settled_calls = enforcer.calls().len();
        flaky.unreadable.store(true, Ordering::Release);
        let held = fresh.tick();
        assert!(matches!(held, CycleOutcome::Applied { .. }), "{held:?}");
        assert_eq!(
            enforcer.calls().len(),
            settled_calls + 1,
            "the pass re-applies the plan it kept"
        );
    }

    /// A second user whose book does not read, with nothing applied yet, is
    /// skipped alone: the first user's new plan still lands (their tunnel loss
    /// must still arm fail-closed), the pass names who was held back, and it
    /// stays unsettled so the next tick asks again.
    #[test]
    fn one_unreadable_newcomer_does_not_freeze_the_pass_for_the_others() {
        struct UnreadableFor {
            inner: PlanEveryone,
            principal: String,
        }
        impl PrincipalPlanSource for UnreadableFor {
            fn plan_for(
                &self,
                principal: &UserPrincipal,
                availability: ChannelAvailability,
            ) -> Option<PlannedPolicy> {
                self.inner.plan_for(principal, availability)
            }
            fn plan_read_for(
                &self,
                principal: &UserPrincipal,
                availability: ChannelAvailability,
            ) -> PlanRead {
                if principal.as_stored() == self.principal {
                    return PlanRead::Unreadable("damaged row".to_owned());
                }
                self.inner.plan_read_for(principal, availability)
            }
        }
        let enforcer = Arc::new(RecordingEnforcer::new(false));
        let cycle = PrincipalEnforcementCycle::new(
            Arc::new(ScriptedPrincipals {
                answer: Some(vec![uid(1000), uid(1001)]),
            }),
            Arc::new(UnreadableFor {
                inner: PlanEveryone {
                    without_policy: Vec::new(),
                },
                principal: uid(1001).as_stored().to_owned(),
            }),
            Arc::clone(&enforcer) as Arc<dyn PolicyEnforcer>,
        )
        .with_pass_inputs(
            crate::pass_inputs::PassInputs::new().with_source("test", Arc::new(|| Some(1))),
        );

        let outcome = cycle.tick();
        let CycleOutcome::Applied {
            principals,
            held_back,
            ..
        } = outcome
        else {
            panic!("the readable user is applied: {outcome:?}");
        };
        assert_eq!(principals, vec![uid(1000).as_stored().to_owned()]);
        assert_eq!(held_back, vec![uid(1001).as_stored().to_owned()]);
        assert_eq!(
            enforcer.calls(),
            vec![vec![uid(1000).as_stored().to_owned()]]
        );
        assert!(
            !matches!(
                cycle.tick_if_changed_logged("timer"),
                CycleOutcome::Unchanged
            ),
            "a held-back book is asked again"
        );
    }

    /// Without per-user routing one table serves everybody, so it carries the
    /// owner's routes; with it, each user keeps their own.
    mod route_table_owner {
        use super::*;
        use nrr_platform_api::active_principals::PresentPrincipal;
        use nrr_platform_api::adapters::{
            AdapterInfo, IfOperStatus, InterfaceType, MockAdapterEventSource,
        };
        use nrr_platform_api::enforcement::{
            DstMatch, EgressBinding, EgressBindingSource, EgressRef, RouteIntent, RouteTableRef,
        };
        use nrr_platform_api::error::PlatformError;
        use nrr_platform_api::route_table::RouteTablePort;
        use std::net::{IpAddr, Ipv4Addr};

        const SHARED_HOST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
        const ETH: u32 = 2;
        const TUN: u32 = 7;

        /// Presence the test moves between passes.
        struct Seats(Mutex<Vec<PresentPrincipal>>);
        impl ActivePrincipalSource for Seats {
            fn active_principals(&self) -> Result<Vec<UserPrincipal>, ActivePrincipalError> {
                Ok(self
                    .present_principals()?
                    .into_iter()
                    .map(|p| p.principal)
                    .collect())
            }
            fn present_principals(&self) -> Result<Vec<PresentPrincipal>, ActivePrincipalError> {
                Ok(self.0.lock().unwrap_or_else(|p| p.into_inner()).clone())
            }
            fn authority(&self) -> &'static str {
                "seats"
            }
        }

        /// uid 1000 sends the shared host over the tunnel, uid 1001 over the
        /// main link: one address, two answers.
        struct Disagreeing;
        impl PrincipalPlanSource for Disagreeing {
            fn plan_for(
                &self,
                principal: &UserPrincipal,
                _availability: ChannelAvailability,
            ) -> Option<PlannedPolicy> {
                let egress = match principal.as_unix_uid()? {
                    1000 => EgressRef::Secondary,
                    1001 => EgressRef::Primary,
                    _ => return None,
                };
                Some(PlannedPolicy {
                    plan: EnforcementPlan {
                        principal: principal.clone(),
                        flows: Vec::new(),
                        routes: vec![RouteIntent {
                            dst: DstMatch::HostV4(SHARED_HOST),
                            egress,
                            metric: crate::route_codegen::SECONDARY_ROUTE_METRIC,
                            table: RouteTableRef::Main,
                        }],
                        policy_rules: Vec::new(),
                    },
                    protection_complete: true,
                    fail_closed_blocks: 0,
                    guard_holding: false,
                    book_input: None,
                })
            }
        }

        struct BothBound;
        impl EgressBindingSource for BothBound {
            fn bindings_for(&self, _: &UserPrincipal) -> EgressBinding {
                EgressBinding {
                    primary: Some("eth0".into()),
                    secondary: Some("tun0".into()),
                }
            }
        }

        fn link(name: &str, index: u32, gateway: Option<Ipv4Addr>) -> AdapterInfo {
            AdapterInfo {
                index,
                adapter_name: name.to_owned(),
                description: String::new(),
                friendly_name: name.to_owned(),
                mac: None,
                interface_type: InterfaceType::Ethernet,
                oper_status: IfOperStatus::Up,
                ipv4_addresses: Vec::new(),
                ipv6_addresses: Vec::new(),
                gateways: gateway.into_iter().collect(),
            }
        }

        fn present(uid: u32, at_seat: bool, signed_in_at: Option<u64>) -> PresentPrincipal {
            PresentPrincipal {
                principal: UserPrincipal::from_linux_uid(uid),
                at_seat,
                signed_in_at,
            }
        }

        struct Rig {
            cycle: PrincipalEnforcementCycle,
            seats: Arc<Seats>,
            table: Arc<nrr_platform_api::MockWindowsApi>,
            enforcer: Arc<RecordingEnforcer>,
        }

        fn rig(initial: Vec<PresentPrincipal>) -> Rig {
            let seats = Arc::new(Seats(Mutex::new(initial)));
            let table = Arc::new(nrr_platform_api::MockWindowsApi::new());
            let adapters = Arc::new(MockAdapterEventSource::new());
            *adapters.adapters.lock().unwrap_or_else(|p| p.into_inner()) = vec![
                link("eth0", ETH, Some(Ipv4Addr::new(192, 0, 2, 1))),
                link("tun0", TUN, None),
            ];
            let enforcer = Arc::new(RecordingEnforcer::new(false));
            let cycle = PrincipalEnforcementCycle::new(
                Arc::clone(&seats) as Arc<dyn ActivePrincipalSource>,
                Arc::new(Disagreeing),
                Arc::clone(&enforcer) as Arc<dyn PolicyEnforcer>,
            )
            .with_routes(Arc::new(crate::route_apply::PlannedRouteApplier::new(
                Arc::clone(&table) as Arc<dyn RouteTablePort>,
                adapters,
                Arc::new(BothBound),
            )));
            Rig {
                cycle,
                seats,
                table,
                enforcer,
            }
        }

        impl Rig {
            fn seat(&self, now: Vec<PresentPrincipal>) {
                *self.seats.0.lock().unwrap_or_else(|p| p.into_inner()) = now;
            }

            /// Interfaces the shared host is routed through.
            fn shared_host_links(&self) -> Vec<u32> {
                self.table
                    .get_ip_forward_table()
                    .expect("table")
                    .iter()
                    .filter(|r| r.destination == IpAddr::V4(SHARED_HOST))
                    .map(|r| r.interface_index)
                    .collect()
            }

            fn owner_uid(&self) -> Option<u32> {
                self.cycle
                    .route_table_owner()
                    .current()
                    .and_then(|p| p.as_unix_uid())
            }
        }

        /// Hands every user a table of their own; the service accounts get
        /// table 1.
        struct PerUser;
        impl nrr_platform_api::route_table::PrincipalRoutingPort for PerUser {
            fn table_for(&self, principal: &UserPrincipal) -> Option<RouteTableRef> {
                principal.as_unix_uid().map(RouteTableRef::Tagged)
            }
            fn system_table(&self) -> RouteTableRef {
                RouteTableRef::Tagged(1)
            }
            fn is_principal_table(&self, table: &RouteTableRef) -> bool {
                matches!(table, RouteTableRef::Tagged(1 | 1000 | 1001))
            }
            fn reconcile_selectors(
                &self,
                _plan: &nrr_platform_api::route_table::SelectorPlan,
            ) -> Result<nrr_platform_api::route_table::SelectorDelta, PlatformError> {
                Ok(Default::default())
            }
            fn clear_selectors(&self) -> Result<usize, PlatformError> {
                Ok(0)
            }
        }

        #[test]
        fn with_per_user_routing_each_user_keeps_their_own_route() {
            let seats = Arc::new(Seats(Mutex::new(vec![
                present(1000, true, Some(50)),
                present(1001, false, Some(10)),
            ])));
            let table = Arc::new(nrr_platform_api::MockWindowsApi::new());
            let adapters = Arc::new(MockAdapterEventSource::new());
            *adapters.adapters.lock().unwrap_or_else(|p| p.into_inner()) = vec![
                link("eth0", ETH, Some(Ipv4Addr::new(192, 0, 2, 1))),
                link("tun0", TUN, None),
            ];
            let cycle = PrincipalEnforcementCycle::new(
                seats as Arc<dyn ActivePrincipalSource>,
                Arc::new(Disagreeing),
                Arc::new(RecordingEnforcer::new(false)) as Arc<dyn PolicyEnforcer>,
            )
            .with_routes(Arc::new(
                crate::route_apply::PlannedRouteApplier::new(
                    Arc::clone(&table) as Arc<dyn RouteTablePort>,
                    adapters,
                    Arc::new(BothBound),
                )
                .with_principal_routing(Arc::new(PerUser)),
            ));

            assert!(matches!(cycle.tick(), CycleOutcome::Applied { .. }));

            let mut links: Vec<(RouteTableRef, u32)> = table
                .get_ip_forward_table()
                .expect("table")
                .into_iter()
                .filter(|r| r.destination == IpAddr::V4(SHARED_HOST))
                .map(|r| (r.table, r.interface_index))
                .collect();
            links.sort_by_key(|(t, _)| format!("{t:?}"));
            assert_eq!(
                links,
                vec![
                    (RouteTableRef::Tagged(1), ETH),
                    (RouteTableRef::Tagged(1000), TUN),
                    (RouteTableRef::Tagged(1001), ETH),
                ],
                "each user's own route, the earlier sign-in's for the system",
            );
        }

        #[test]
        fn only_the_owner_s_route_for_a_shared_address_lands() {
            let r = rig(vec![
                present(1000, true, Some(50)),
                present(1001, false, Some(10)),
            ]);
            assert!(matches!(r.cycle.tick(), CycleOutcome::Applied { .. }));
            assert_eq!(
                r.shared_host_links(),
                vec![ETH],
                "the earlier sign-in's route, though the other user is at the seat"
            );
            assert_eq!(r.owner_uid(), Some(1001));
            assert_eq!(
                r.enforcer.calls(),
                vec![vec!["unix:uid:1000".to_owned(), "unix:uid:1001".to_owned()]],
                "both users' filters stay in force",
            );

            r.seat(vec![
                present(1000, false, Some(50)),
                present(1001, true, Some(10)),
            ]);
            r.cycle.tick();
            assert_eq!(
                r.shared_host_links(),
                vec![ETH],
                "the seat moving changes nothing"
            );
            assert_eq!(r.owner_uid(), Some(1001));
        }

        #[test]
        fn with_nobody_at_a_seat_the_earliest_sign_in_owns_the_table() {
            let r = rig(vec![
                present(1000, false, Some(50)),
                present(1001, false, Some(10)),
            ]);
            r.cycle.tick();
            assert_eq!(r.shared_host_links(), vec![ETH]);
            assert_eq!(r.owner_uid(), Some(1001));
        }

        #[test]
        fn when_the_owner_leaves_the_next_one_s_routes_take_over() {
            let r = rig(vec![
                present(1001, false, Some(10)),
                present(1000, false, Some(50)),
            ]);
            r.cycle.tick();
            assert_eq!(r.shared_host_links(), vec![ETH]);

            r.seat(vec![present(1000, false, Some(50))]);
            r.cycle.tick();
            assert_eq!(r.shared_host_links(), vec![TUN]);
            assert_eq!(r.owner_uid(), Some(1000));
        }

        #[test]
        fn nobody_present_leaves_no_routes() {
            let r = rig(vec![present(1000, true, Some(50))]);
            r.cycle.tick();
            assert_eq!(r.shared_host_links(), vec![TUN]);

            r.seat(Vec::new());
            r.cycle.tick();
            assert!(r.shared_host_links().is_empty());
            assert_eq!(r.owner_uid(), None);
        }

        fn paused_rig(keep: bool) -> Rig {
            let r = rig(vec![present(1000, true, Some(50))]);
            Rig {
                cycle: r
                    .cycle
                    .with_paused_principals(Arc::new(|| vec!["unix:uid:1000".to_owned()]))
                    .with_keep_routes_when_paused(Arc::new(move || keep)),
                ..r
            }
        }

        #[test]
        fn a_paused_user_keeps_their_rule_routes_but_not_their_filters_when_asked() {
            let r = paused_rig(true);
            r.cycle.tick();
            assert_eq!(r.shared_host_links(), vec![TUN]);
            assert_eq!(r.enforcer.calls(), vec![Vec::<String>::new()]);
        }

        #[test]
        fn a_paused_user_loses_their_routes_when_the_setting_is_off() {
            let r = paused_rig(false);
            r.cycle.tick();
            assert!(r.shared_host_links().is_empty());
            assert_eq!(r.enforcer.calls(), vec![Vec::<String>::new()]);
        }

        /// A paused user who keeps their routes keeps them while their book
        /// cannot be read, and the pass stays unsettled so the next one asks
        /// again.
        #[test]
        fn a_paused_user_keeps_their_routes_while_the_book_is_unreadable() {
            struct Flaky(AtomicBool);
            impl PrincipalPlanSource for Flaky {
                fn plan_for(
                    &self,
                    principal: &UserPrincipal,
                    availability: ChannelAvailability,
                ) -> Option<PlannedPolicy> {
                    Disagreeing.plan_for(principal, availability)
                }
                fn plan_read_for(
                    &self,
                    principal: &UserPrincipal,
                    availability: ChannelAvailability,
                ) -> PlanRead {
                    if self.0.load(Ordering::Acquire) {
                        return PlanRead::Unreadable("damaged row".to_owned());
                    }
                    match self.plan_for(principal, availability) {
                        Some(planned) => PlanRead::Planned(planned),
                        None => PlanRead::NoPolicy,
                    }
                }
            }
            let r = rig(vec![present(1000, true, Some(50))]);
            let flaky = Arc::new(Flaky(AtomicBool::new(false)));
            let table = Arc::clone(&r.table);
            let adapters = Arc::new(MockAdapterEventSource::new());
            *adapters.adapters.lock().unwrap_or_else(|p| p.into_inner()) = vec![
                link("eth0", ETH, Some(Ipv4Addr::new(192, 0, 2, 1))),
                link("tun0", TUN, None),
            ];
            let cycle = PrincipalEnforcementCycle::new(
                Arc::clone(&r.seats) as Arc<dyn ActivePrincipalSource>,
                Arc::clone(&flaky) as Arc<dyn PrincipalPlanSource>,
                Arc::clone(&r.enforcer) as Arc<dyn PolicyEnforcer>,
            )
            .with_routes(Arc::new(crate::route_apply::PlannedRouteApplier::new(
                Arc::clone(&table) as Arc<dyn RouteTablePort>,
                adapters,
                Arc::new(BothBound),
            )))
            .with_paused_principals(Arc::new(|| vec!["unix:uid:1000".to_owned()]))
            .with_keep_routes_when_paused(Arc::new(|| true))
            .with_pass_inputs(
                crate::pass_inputs::PassInputs::new().with_source("test", Arc::new(|| Some(1))),
            );
            let r = Rig { cycle, ..r };

            r.cycle.tick();
            assert_eq!(r.shared_host_links(), vec![TUN]);

            flaky.0.store(true, Ordering::Release);
            r.cycle.tick();
            assert_eq!(
                r.shared_host_links(),
                vec![TUN],
                "an unreadable book must not take the kept routes away"
            );
            assert!(
                !matches!(
                    r.cycle.tick_if_changed_logged("timer"),
                    CycleOutcome::Unchanged
                ),
                "a held-back book is asked again"
            );
            assert_eq!(r.shared_host_links(), vec![TUN]);
        }

        /// Between two users who signed in at the same moment the seat decides
        /// the owner. Switching it leaves the present set as it was; the owner
        /// is what moved, and the pass must not skip that.
        #[test]
        fn a_seat_switch_is_not_skipped_as_unchanged() {
            let Rig {
                cycle,
                seats,
                table,
                enforcer,
            } = rig(vec![
                present(1000, true, Some(10)),
                present(1001, false, Some(10)),
            ]);
            let r = Rig {
                cycle: cycle.with_pass_inputs(
                    crate::pass_inputs::PassInputs::new().with_source("test", Arc::new(|| Some(1))),
                ),
                seats,
                table,
                enforcer,
            };
            r.cycle.tick_if_changed_logged("timer");
            assert!(matches!(
                r.cycle.tick_if_changed_logged("timer"),
                CycleOutcome::Unchanged
            ));

            r.seat(vec![
                present(1000, false, Some(10)),
                present(1001, true, Some(10)),
            ]);
            assert!(!matches!(
                r.cycle.tick_if_changed_logged("timer"),
                CycleOutcome::Unchanged
            ));
            assert_eq!(r.shared_host_links(), vec![ETH]);
        }
    }

    /// What the cycle tells each present principal about their own channels.
    mod channel_status {
        use super::*;
        use nrr_platform_api::enforcement::{ChannelState, EnforcementFailure};
        use nrr_shared::ipc_payloads::StatusUpdateEvent;
        use std::collections::HashMap;

        /// Every plan applies; each principal's channels read as the test set
        /// them, usable until then.
        #[derive(Default)]
        struct Channels(Mutex<HashMap<String, ChannelReport>>);
        impl Channels {
            fn set_secondary(&self, principal: &UserPrincipal, secondary: ChannelState) {
                self.0.lock().unwrap_or_else(|p| p.into_inner()).insert(
                    principal.as_stored().to_owned(),
                    ChannelReport {
                        primary: ChannelState::Usable,
                        secondary,
                    },
                );
            }
        }
        impl PolicyEnforcer for Channels {
            fn enforce(
                &self,
                plans: &[EnforcementPlan],
            ) -> Result<ApplyReport, EnforcementFailure> {
                Ok(ApplyReport {
                    applied: plans.len(),
                    skipped: 0,
                    failed: 0,
                    notes: Vec::new(),
                })
            }
            fn channel_availability(&self, principal: &UserPrincipal) -> ChannelAvailability {
                self.channel_report(principal).availability()
            }
            fn channel_report(&self, principal: &UserPrincipal) -> ChannelReport {
                self.0
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(principal.as_stored())
                    .cloned()
                    .unwrap_or(ChannelReport {
                        primary: ChannelState::Usable,
                        secondary: ChannelState::Usable,
                    })
            }
            fn teardown(&self) -> Result<(), EnforcementFailure> {
                Ok(())
            }
        }

        struct Rig {
            cycle: PrincipalEnforcementCycle,
            channels: Arc<Channels>,
            bus: Arc<crate::ipc_handlers::event_bus::EventBus>,
            outages: Arc<crate::outage_blocks::OutageBlocks>,
        }

        fn rig() -> Rig {
            let channels = Arc::new(Channels::default());
            let bus = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
            let outages = Arc::new(crate::outage_blocks::OutageBlocks::new());
            let board = crate::app_enforcement_status::RouteEnforcementStatus::new();
            assert!(board.watch_outages(Arc::clone(&outages)));
            let cycle = PrincipalEnforcementCycle::new(
                Arc::new(ScriptedPrincipals {
                    answer: Some(vec![uid(1000), uid(1001)]),
                }),
                Arc::new(PlanEveryone {
                    without_policy: Vec::new(),
                }),
                Arc::clone(&channels) as Arc<dyn PolicyEnforcer>,
            )
            .with_events(Arc::clone(&bus))
            .with_enforcement_status(board);
            Rig {
                cycle,
                channels,
                bus,
                outages,
            }
        }

        /// `(role, status)` of every status push `principal`'s client got.
        fn heard(
            bus: &crate::ipc_handlers::event_bus::EventBus,
            principal: &UserPrincipal,
        ) -> Vec<(String, String)> {
            let sub = bus.subscribe_as(
                format!("gui-{}", principal.as_stored()),
                Some(principal.as_stored().to_owned()),
                Some(0),
            );
            bus.peek_pending_for(&sub.subscription_id, 256)
                .into_iter()
                .filter_map(|e| match e.event {
                    StatusUpdateEvent::EnforcementStatusChanged { status, role, .. } => {
                        Some((role, status))
                    }
                    _ => None,
                })
                .collect()
        }

        fn said(role: &str, status: &str) -> (String, String) {
            (role.to_owned(), status.to_owned())
        }

        #[test]
        fn a_tunnel_going_down_is_told_once_and_only_to_its_owner() {
            let r = rig();
            r.cycle.tick();
            let healthy = vec![said("primary", "ok"), said("secondary", "ok")];
            assert_eq!(heard(&r.bus, &uid(1000)), healthy);

            r.channels.set_secondary(&uid(1000), ChannelState::Down);
            r.cycle.tick();
            r.cycle.tick();
            let mut down = healthy.clone();
            down.push(said("secondary", "secondary-down"));
            assert_eq!(
                heard(&r.bus, &uid(1000)),
                down,
                "an unchanged pass is not news"
            );
            assert_eq!(
                heard(&r.bus, &uid(1001)),
                healthy,
                "another user's link is not theirs"
            );

            let board = r.cycle.enforcement_status().expect("wired");
            assert_eq!(
                board
                    .status_of(uid(1000).as_stored(), "secondary")
                    .as_deref(),
                Some("secondary-down"),
                "a client that connects later reads the standing status",
            );

            r.channels.set_secondary(&uid(1000), ChannelState::Usable);
            r.cycle.tick();
            let mut back = down;
            back.push(said("secondary", "ok"));
            assert_eq!(heard(&r.bus, &uid(1000)), back);
        }

        #[test]
        fn the_outage_list_opens_and_closes_with_the_owners_tunnel() {
            let r = rig();
            r.cycle.tick();
            assert_eq!(r.outages.snapshot(uid(1000).as_stored()).episode, None);

            r.channels.set_secondary(&uid(1000), ChannelState::Down);
            r.cycle.tick();
            let open = r.outages.snapshot(uid(1000).as_stored()).episode;
            assert!(open.is_some_and(|e| e.until_ms.is_none()), "{open:?}");
            assert_eq!(r.outages.snapshot(uid(1001).as_stored()).episode, None);

            r.channels.set_secondary(&uid(1000), ChannelState::Usable);
            r.cycle.tick();
            let closed = r.outages.snapshot(uid(1000).as_stored()).episode;
            assert!(closed.is_some_and(|e| e.until_ms.is_some()), "{closed:?}");
        }

        /// Read before the skip: a change the plans cannot see is still told.
        #[test]
        fn a_skipped_pass_still_reports() {
            let Rig {
                cycle, channels, ..
            } = rig();
            let cycle = cycle.with_pass_inputs(
                crate::pass_inputs::PassInputs::new().with_source("test", Arc::new(|| Some(1))),
            );
            channels.set_secondary(&uid(1001), ChannelState::Down);
            assert!(matches!(
                cycle.tick_if_changed_logged("timer"),
                CycleOutcome::Applied { .. }
            ));
            // Unbinding a link that was down leaves every plan as it was.
            channels.set_secondary(&uid(1001), ChannelState::Unbound);
            assert!(matches!(
                cycle.tick_if_changed_logged("timer"),
                CycleOutcome::Unchanged
            ));
            let board = cycle.enforcement_status().expect("wired");
            assert_eq!(
                board
                    .status_of(uid(1001).as_stored(), "secondary")
                    .as_deref(),
                Some("ok"),
                "the outage ends with the binding",
            );
        }

        #[test]
        fn without_a_board_nothing_is_reported() {
            let bus = Arc::new(crate::ipc_handlers::event_bus::EventBus::new());
            let channels = Arc::new(Channels::default());
            channels.set_secondary(&uid(1000), ChannelState::Down);
            let cycle = PrincipalEnforcementCycle::new(
                Arc::new(ScriptedPrincipals {
                    answer: Some(vec![uid(1000)]),
                }),
                Arc::new(PlanEveryone {
                    without_policy: Vec::new(),
                }),
                channels,
            )
            .with_events(Arc::clone(&bus));
            cycle.tick();
            assert!(cycle.enforcement_status().is_none());
            assert!(heard(&bus, &uid(1000)).is_empty());
        }
    }
}
