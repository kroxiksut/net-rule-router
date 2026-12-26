// GUI/tray/console <-> service IPC contract. The operation catalogue lives in
// `catalog`, the operation names in `operation_name`, the envelope and
// versioning rules in `protocol`.

use core::fmt;
use std::str::FromStr;

mod catalog;
mod operation_name;
mod protocol;

pub use catalog::{ipc_operation_catalog, ipc_operation_spec, IpcOperationSpec};
pub use operation_name::IpcOperationName;
pub use protocol::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcInteractionClass {
    Query,
    Command,
    LongRunningOperation,
    EventUpdate,
    HealthCheck,
}

impl IpcInteractionClass {
    pub const ALL: [Self; 5] = [
        Self::Query,
        Self::Command,
        Self::LongRunningOperation,
        Self::EventUpdate,
        Self::HealthCheck,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Command => "command",
            Self::LongRunningOperation => "long-running-operation",
            Self::EventUpdate => "event-update",
            Self::HealthCheck => "health-check",
        }
    }
}

impl fmt::Display for IpcInteractionClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// What kind of client is on the other end, and therefore what it is allowed to
/// ask for.
///
/// A profile can only ever NARROW what an already-authorized caller may do — it
/// is not an authorization mechanism of its own. The real gates are the channel
/// ACL (Windows) or the socket directory's `0700` (Unix), the per-principal
/// partition, and the elevation requirement on privileged classes. What the
/// profile adds is that a client which has no business changing policy cannot do
/// so by accident or by bug.
///
/// How the profile is established differs per OS, and honestly so: Windows
/// PROVES it from the connecting executable, while `SO_PEERCRED` on Unix yields
/// uid/pid/gid but not the executable, so there the caller declares its kind at
/// handshake time and is held to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcClientProfile {
    GuiInteractive,
    TrayLightweight,
    /// The administrative console: reads and diagnoses, never changes policy.
    AdminConsole,
    /// The terminal interface: the window's policy surface without the desktop
    /// shell. Asks for elevation on demand, in its own terminal.
    Tui,
    /// Reserved for a future browser native host. This profile is not itself
    /// authentication and permits only explicitly listed read operations.
    BrowserNative,
    /// Local automation, restricted to explicitly admitted observations.
    CtlReadOnly,
    /// Automation may confirm its own explicitly reviewed rules change.
    CtlRulesWriter,
    /// Transport-observed ceiling for the automation executable.
    CtlAutomation,
    /// Automation may confirm its own reviewed connection assignment.
    CtlConnectionWriter,
    /// Automation may confirm a reviewed rules-store rollback alert.
    CtlSecurityWriter,
    /// Internal result of incompatible automation profile negotiation.
    Denied,
}

impl IpcClientProfile {
    pub const ALL: [Self; 10] = [
        Self::GuiInteractive,
        Self::TrayLightweight,
        Self::AdminConsole,
        Self::Tui,
        Self::BrowserNative,
        Self::CtlReadOnly,
        Self::CtlRulesWriter,
        Self::CtlAutomation,
        Self::CtlConnectionWriter,
        Self::CtlSecurityWriter,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::GuiInteractive => "gui-interactive",
            Self::TrayLightweight => "tray-lightweight",
            Self::AdminConsole => "admin-console",
            Self::Tui => "tui",
            Self::BrowserNative => "browser-native",
            Self::CtlReadOnly => "ctl-read-only",
            Self::CtlRulesWriter => "ctl-rules-writer",
            Self::CtlAutomation => "ctl-automation",
            Self::CtlConnectionWriter => "ctl-connection-writer",
            Self::CtlSecurityWriter => "ctl-security-writer",
            Self::Denied => "denied",
        }
    }

    /// Whether a caller with this profile may invoke an operation of `class`.
    ///
    /// The console is restricted to read-only and diagnostic classes. The
    /// reserved browser profile allows only the broad class containing
    /// negotiation and policy reads: the operation catalogue lists exact operations.
    /// Both checks are enforced by the service; neither authenticates a peer.
    pub const fn permits(self, class: crate::ipc_transport::IpcOperationClass) -> bool {
        use crate::ipc_transport::IpcOperationClass as C;
        match self {
            Self::GuiInteractive | Self::TrayLightweight | Self::Tui => true,
            Self::AdminConsole => matches!(
                class,
                C::ReadSnapshot | C::DiagnosticQuery | C::DiagnosticAction
            ),
            // The operation catalogue restricts this broad class to negotiation
            // and the personal browser policy read.
            Self::BrowserNative => matches!(class, C::ReadSnapshot),
            Self::CtlReadOnly => matches!(class, C::ReadSnapshot | C::DiagnosticAction),
            Self::CtlRulesWriter
            | Self::CtlConnectionWriter
            | Self::CtlSecurityWriter
            | Self::CtlAutomation => matches!(
                class,
                C::ReadSnapshot | C::DiagnosticAction | C::UserScopedMutation
            ),
            Self::Denied => false,
        }
    }

    /// Whether this caller may be shown an authentication prompt for a
    /// privileged operation. The window and the terminal have a person in front
    /// of them; the tray and the console do not ask. A terminal with no agent to
    /// answer (SSH without one) is refused by the authority itself.
    pub const fn may_prompt_for_elevation(self) -> bool {
        matches!(self, Self::GuiInteractive | Self::Tui)
    }

    /// The narrower of two profiles: what the OS proved, and what the caller
    /// declared. Declaration never widens.
    ///
    /// The browser profile is narrower than all existing profiles. When tray
    /// and terminal are incomparable, their intersection is the console.
    pub fn narrowed_by(self, declared: Self) -> Self {
        if self == Self::Denied || declared == Self::Denied {
            return Self::Denied;
        }
        if self == Self::CtlAutomation {
            return match declared {
                Self::CtlAutomation
                | Self::CtlReadOnly
                | Self::CtlRulesWriter
                | Self::CtlConnectionWriter => declared,
                Self::CtlSecurityWriter => declared,
                _ => Self::Denied,
            };
        }
        if declared == Self::CtlAutomation {
            return match self {
                Self::CtlReadOnly
                | Self::CtlRulesWriter
                | Self::CtlConnectionWriter
                | Self::CtlSecurityWriter => self,
                _ => Self::Denied,
            };
        }
        if self == Self::CtlRulesWriter && declared == Self::CtlReadOnly {
            return Self::CtlReadOnly;
        }
        if self == Self::CtlConnectionWriter && declared == Self::CtlReadOnly {
            return Self::CtlReadOnly;
        }
        if self == Self::CtlReadOnly
            || declared == Self::CtlReadOnly
            || self == Self::CtlRulesWriter
            || declared == Self::CtlRulesWriter
            || self == Self::CtlConnectionWriter
            || declared == Self::CtlConnectionWriter
            || self == Self::CtlSecurityWriter
            || declared == Self::CtlSecurityWriter
        {
            return if self == declared { self } else { Self::Denied };
        }
        if self.is_within(declared) {
            self
        } else if declared.is_within(self) {
            declared
        } else {
            Self::AdminConsole
        }
    }

    /// Whether everything `self` may do, `other` may do too. The browser
    /// profile is narrower than the console; tray and terminal sit inside the
    /// window by `allowed_clients`, as a contract test holds.
    const fn is_within(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::BrowserNative, _)
                | (
                    Self::AdminConsole,
                    Self::AdminConsole | Self::GuiInteractive | Self::TrayLightweight | Self::Tui
                )
                | (Self::GuiInteractive, Self::GuiInteractive)
                | (
                    Self::TrayLightweight,
                    Self::TrayLightweight | Self::GuiInteractive
                )
                | (Self::Tui, Self::Tui | Self::GuiInteractive)
        )
    }
}

impl fmt::Display for IpcClientProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

impl FromStr for IpcClientProfile {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "gui" | "gui-interactive" => Ok(Self::GuiInteractive),
            "tray" | "tray-lightweight" => Ok(Self::TrayLightweight),
            // The console's own spelling was missing here while `slug()`
            // emitted it — the parser could not read back what the SSOT
            // writes, so a profile round-trip through text silently failed for
            // the one profile whose whole purpose is to be RESTRICTED.
            "console" | "admin-console" => Ok(Self::AdminConsole),
            "tui" => Ok(Self::Tui),
            "browser-native" => Ok(Self::BrowserNative),
            "ctl-read-only" => Ok(Self::CtlReadOnly),
            "ctl-rules-writer" => Ok(Self::CtlRulesWriter),
            "ctl-automation" => Ok(Self::CtlAutomation),
            "ctl-connection-writer" => Ok(Self::CtlConnectionWriter),
            "ctl-security-writer" => Ok(Self::CtlSecurityWriter),
            _ => Err("unknown ipc client profile"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcExecutionModel {
    SyncReply,
    AsyncAccepted,
    AsyncWithOperationHandle,
}

impl IpcExecutionModel {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::SyncReply => "sync-reply",
            Self::AsyncAccepted => "async-accepted",
            Self::AsyncWithOperationHandle => "async-with-operation-handle",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcLifecycleStage {
    BootstrapNegotiation,
    InitialSnapshotLoad,
    StatusSubscriptionOrPolling,
    MutationRequest,
    ResultAndStateRefresh,
}

impl IpcLifecycleStage {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::BootstrapNegotiation => "bootstrap-negotiation",
            Self::InitialSnapshotLoad => "initial-snapshot-load",
            Self::StatusSubscriptionOrPolling => "status-subscription-or-polling",
            Self::MutationRequest => "mutation-request",
            Self::ResultAndStateRefresh => "result-and-state-refresh",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcUpdateModel {
    Polling,
    PushEvents,
    Hybrid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcDataDeliveryKind {
    FullSnapshot,
    IncrementalUpdate,
}

const IPC_LIFECYCLE_STAGES: [IpcLifecycleStage; 5] = [
    IpcLifecycleStage::BootstrapNegotiation,
    IpcLifecycleStage::InitialSnapshotLoad,
    IpcLifecycleStage::StatusSubscriptionOrPolling,
    IpcLifecycleStage::MutationRequest,
    IpcLifecycleStage::ResultAndStateRefresh,
];

pub fn ipc_lifecycle_stages() -> &'static [IpcLifecycleStage] {
    &IPC_LIFECYCLE_STAGES
}

#[cfg(test)]
mod tests;
