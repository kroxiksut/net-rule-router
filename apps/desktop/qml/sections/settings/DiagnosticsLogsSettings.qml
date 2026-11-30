import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../../theme"
import "../../components"
import "../../flows"
import "../../lib/pure.js" as Pure

GroupBox {
    id: group
    property var root
    title: root.tr("diag.section.title", "Diagnostics and Logs")
    Layout.fillWidth: true

    // The window's snapshot, re-read on service events and on opening this
    // page; the launch context would hold these numbers until a restart.
    readonly property var storageView: Pure.diagnosticsStorageView(root.diagnosticsSnapshot)
    readonly property var storageHealth: storageView.storageHealth
    readonly property var auditChain: storageView.auditChain
    readonly property int defaultLogsMaxAgeDays: 90
    readonly property int defaultLogsMaxSizeMb: 50
    readonly property int defaultAuditMaxAgeDays: 365
    readonly property int defaultAuditMaxSizeMb: 50

    // The archive privacy tier and the session-only scope live on `root`, shared
    // with the Diagnostics page's export, so both surfaces present one choice.

    function formatBytes(value) {
        var n = Number(value || 0)
        if (!isFinite(n) || n < 0) n = 0
        if (n < 1024) return n + " B"
        if (n < 1048576) return (n / 1024).toFixed(1) + " KB"
        if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB"
        return (n / 1073741824).toFixed(2) + " GB"
    }

    // Mirrors LogsSection._performLogsClear; the service never touches the
    // audit trail here.
    property bool _clearing: false
    function _performLogsClear() {
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcLogsClear !== "function") {
            root.statusLine = root.tr("status.bridge-unavailable", "Service bridge not connected.")
            return
        }
        group._clearing = true
        var corr = nrrNativeBridge.rpcLogsClear(false, false)
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            group._clearing = false
            if (!ok) {
                root.statusLine = root.tr("status.logs-cleared-failed", "Failed to clear logs: ")
                    + ((typeof root.ipcErrorLabel === "function")
                        ? root.ipcErrorLabel(String(errorCode || "unknown"))
                        : String(errorCode || "unknown"))
                return
            }
            // The storage card would otherwise show the deleted files' size.
            root.refreshDiagnosticsSnapshot()
            var files = Number((payload && payload["files-deleted"]) || 0)
            var bytes = Number((payload && payload["bytes-freed"]) || 0)
            root.statusLine = root.tr("status.logs-cleared",
                "Operational logs cleared: {count} file(s), {size}")
                .replace("{count}", String(files))
                .replace("{size}", group.formatBytes(bytes))
        })
    }

    // Retention is read from the service on open and written through
    // settings.log-retention.set; sizes travel in bytes.
    property bool _logRetentionApplying: false
    // Dirty-tracking baseline — last-loaded/last-applied values, captured in
    // raw units (days / bytes) so a unit-combo change that leaves the number
    // the same but changes the underlying byte value still counts as dirty.
    property int _logRetentionBaselineLogsMaxAgeDays: 0
    property real _logRetentionBaselineLogsMaxSizeBytes: 0
    property int _logRetentionBaselineAuditMaxAgeDays: 0
    property real _logRetentionBaselineAuditMaxSizeBytes: 0
    readonly property bool _logRetentionDirty:
        logsMaxAge.value !== _logRetentionBaselineLogsMaxAgeDays
        || (logsMaxSize.value * group._sizeUnitMultiplier(logsSizeUnitCombo.currentIndex))
            !== _logRetentionBaselineLogsMaxSizeBytes
        || auditMaxAge.value !== _logRetentionBaselineAuditMaxAgeDays
        || (auditMaxSize.value * group._sizeUnitMultiplier(auditSizeUnitCombo.currentIndex))
            !== _logRetentionBaselineAuditMaxSizeBytes
    function _sizeUnitMultiplier(idx) {
        // combo order: 0=kb, 1=mb (MiB). GB is not offered for either budget:
        // the spin box caps the NUMBER, so a gigabyte unit turned the same cap
        // into a limit a thousand times larger — a value nobody can have meant.
        return idx === 0 ? 1024 : 1048576
    }
    function _captureLogRetentionBaseline() {
        _logRetentionBaselineLogsMaxAgeDays = logsMaxAge.value
        _logRetentionBaselineLogsMaxSizeBytes =
            logsMaxSize.value * group._sizeUnitMultiplier(logsSizeUnitCombo.currentIndex)
        _logRetentionBaselineAuditMaxAgeDays = auditMaxAge.value
        _logRetentionBaselineAuditMaxSizeBytes =
            auditMaxSize.value * group._sizeUnitMultiplier(auditSizeUnitCombo.currentIndex)
    }
    function _populateLogRetention(dto) {
        if (!dto) return
        if (dto["log-max-age-days"] !== undefined)
            logsMaxAge.value = Number(dto["log-max-age-days"])
        if (dto["log-max-size-bytes"] !== undefined) {
            logsSizeUnitCombo.currentIndex = 1 // display in MB
            logsMaxSize.value = Math.max(1,
                Math.round(Number(dto["log-max-size-bytes"]) / 1048576))
        }
        if (dto["audit-max-age-days"] !== undefined)
            auditMaxAge.value = Number(dto["audit-max-age-days"])
        if (dto["audit-max-size-bytes"] !== undefined) {
            auditSizeUnitCombo.currentIndex = 1 // display in MB
            auditMaxSize.value = Math.max(1,
                Math.round(Number(dto["audit-max-size-bytes"]) / 1048576))
        }
        // Loaded (or re-loaded after a successful apply) — reset the dirty baseline.
        group._captureLogRetentionBaseline()
    }
    function _applyLogRetention() {
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined" || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcLogRetentionConfigSet !== "function") {
            root.statusLine = root.tr("status.bridge-unavailable", "Service bridge not connected.")
            return
        }
        // The set replaces all four limits: only the ones edited here travel,
        // laid over a read made now, so a page that never loaded (or another
        // client's change since) does not put defaults back.
        var shown = {
            "log-max-age-days": Math.round(logsMaxAge.value),
            "log-max-size-bytes": Math.round(logsMaxSize.value)
                * group._sizeUnitMultiplier(logsSizeUnitCombo.currentIndex),
            "audit-max-age-days": Math.round(auditMaxAge.value),
            "audit-max-size-bytes": Math.round(auditMaxSize.value)
                * group._sizeUnitMultiplier(auditSizeUnitCombo.currentIndex)
        }
        var baseline = {
            "log-max-age-days": group._logRetentionBaselineLogsMaxAgeDays,
            "log-max-size-bytes": group._logRetentionBaselineLogsMaxSizeBytes,
            "audit-max-age-days": group._logRetentionBaselineAuditMaxAgeDays,
            "audit-max-size-bytes": group._logRetentionBaselineAuditMaxSizeBytes
        }
        var failed = function(errorCode) {
            group._logRetentionApplying = false
            root.statusLine = root.tr("status.log-retention-failed",
                "Failed to save retention settings: ")
                + ((typeof root.ipcErrorLabel === "function")
                    ? root.ipcErrorLabel(String(errorCode || "unknown"))
                    : String(errorCode || "unknown"))
        }
        group._logRetentionApplying = true
        var readCorr = nrrNativeBridge.rpcLogRetentionConfigGet()
        root.rpc.registerRpcCallback(readCorr, function(readOk, fresh, readCode) {
            if (!readOk || !fresh) {
                failed(readCode)
                return
            }
            var payload = {}
            for (var key in shown)
                payload[key] = shown[key] !== baseline[key] ? shown[key] : fresh[key]
            var corr = nrrNativeBridge.rpcLogRetentionConfigSet(payload)
            root.rpc.registerRpcCallback(corr, function(ok, resp, errorCode, errorMessage) {
                if (!ok) {
                    failed(errorCode)
                    return
                }
                group._logRetentionApplying = false
                // resp is the authoritative LogRetentionConfigDto echo.
                group._populateLogRetention(resp)
                root.statusLine = root.tr("status.log-retention-saved", "Retention settings saved.")
            })
        })
    }
    function _fetchLogRetentionConfig() {
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined" || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcLogRetentionConfigGet !== "function") {
            return // keep the launch-context defaults
        }
        var corr = nrrNativeBridge.rpcLogRetentionConfigGet()
        root.rpc.registerRpcCallback(corr, function(ok, resp, errorCode, errorMessage) {
            if (ok) group._populateLogRetention(resp)
        })
    }

    // + S2 — Service stability config. Draft buffer
    // Mirrors `ServiceStabilityConfigDto`.
    // Numeric fields persist across recoverable↔critical toggles so a
    // user does not lose their input when previewing the other mode.
    // `backoffCapSec` is the **only** field shown in user-friendly
    // seconds; on the wire it is multiplied by 1000 to match the
    // schema's `backoff-cap-ms` (CHECK 1000–60000). After S2 the
    // supervisor honours all three values for real (per-task backoff
    // schedule wired through `build_ipc_accept_task_bundle`).
    property bool _stabilityDraftIsCritical: false
    property int  _stabilityDraftMaxRestarts: 20
    property int  _stabilityDraftBackoffBaseMs: 100
    property int  _stabilityDraftBackoffCapSec: 5
    // Verbose service logging is apply-on-change (LIVE) and reported by the
    // service (`root.serviceVerboseLoggingMode`), so it is NOT drafted here.
    // A request parked while the service is down, shown until delivered.
    property string _verboseParkedChange: ""
    // Wall clock for the remaining-time text; ticks only while a window runs.
    property real _verboseNowMs: Date.now()
    // The enforcement-mode + liveness-window carry-forward props
    // are GONE: `_saveStabilityConfig` now goes through the merge-on-Get
    // `root.applyServiceStabilityPatch`, which preserves every field this panel
    // does not own, so nothing has to be re-sent here.
    // Showing the connection trace in Diagnostics is drafted here. Writing it
    // to the log is a live window like verbose logging (`root.serviceConnTraceLog*`);
    // only a request parked while the service is down is kept here.
    property bool _stabilityDraftConnTraceGui: false
    property string _connTraceParkedChange: ""
    // Rule-scope + routing-stop-policy MOVED to Routing
    // settings ("System-level routing"). No longer drafted / saved / loaded here;
    // they apply-on-change there through the shared clobber-safe writer.
    // FQDN cache refresh cadence (seconds). Edited in MINUTES via the
    // SpinBox below; sent/received in seconds. Clamped to 60..86400 (1 min..24 h)
    // on both sides — the SpinBox limits are a convenience, the Rust backend is
    // authoritative. Default 5 min. Rides the same admin-gated Save round-trip.
    property int _stabilityDraftCacheRefreshSecs: 300
    // SSOT bounds (mirror nrr_domain::decision_lookup::CACHE_REFRESH_*), in MINUTES.
    readonly property int _cacheRefreshMinMinutes: 1
    readonly property int _cacheRefreshMaxMinutes: 1440
    // Idle delay before this panel's drafts are committed, in seconds.
    // The Rust preference store clamps to the same range; the spin box limits
    // are a convenience, the backend is authoritative.
    readonly property int _autosaveMinSecs: 15
    readonly property int _autosaveMaxSecs: 600
    property bool _stabilityDirty: false
    property bool _stabilityJustSaved: false
    property bool _stabilityLoading: false
    property string _stabilityErrorCode: ""

    // The accept policy is sent only where the service applies the whole row.
    readonly property bool _stabilityClientValid:
        !root.serviceStabilitySupported
        || _stabilityDraftIsCritical
        || (_stabilityDraftBackoffCapSec * 1000 >= _stabilityDraftBackoffBaseMs)

    /// Arm the draft state after a user edit.
    ///
    /// While the service is REACHABLE the drafts are committed by one of three
    /// deferred paths (footer Apply, the section-switch guard, or the idle
    /// autosave timer), so arming alone is enough. While the service is
    /// UNREACHABLE none of those is guaranteed to run: quitting through the tray
    /// "Exit" tears the window down without passing through any of them, and the
    /// drafts — which only ever live in memory until a save parks them — are
    /// lost silently. So an offline edit is parked at click time instead: the
    /// offline branch of `_saveStabilityConfig` writes the drafts into the
    /// pending-intents store synchronously and clears the dirty flag. That
    /// branch never calls back into this function, so there is no recursion.
    function _markStabilityDirty() {
        _stabilityDirty = true
        _stabilityJustSaved = false
        _stabilityErrorCode = ""
        if (typeof root.setUnsavedChanges === "function") {
            root.setUnsavedChanges("diagnostics-logs", true)
        }
        if (!root._routingBackendConnected()) {
            _saveStabilityConfig()
        }
    }

    function _editConnTraceGuiDraft(value) {
        _stabilityDraftConnTraceGui = value
        _markStabilityDirty()
    }

    /// A trace-log window picked in either card: applied live, or parked and
    /// shown as pending while the service is down.
    function _requestConnTraceLog(change) {
        if (!root._routingBackendConnected()) _connTraceParkedChange = change
        root.applyConnTraceLog(change, "user:conn-trace-log")
    }

    function _parkedChangeOf(parked, key) {
        return parked.hasOwnProperty(key) ? String(parked[key]) : ""
    }

    function _applyStabilityFromPayload(payload) {
        if (!payload) return
        // A key the user parked while the service was down outranks what the
        // service reports, on the live path too — otherwise the first read
        // after the service starts paints its defaults over a decision that
        // has not been delivered yet, and the checkbox appears to reset
        // itself. The mirror below still records what the service said.
        var parked = (typeof root._readPendingOffline === "function")
            ? (root._readPendingOffline()["stability"] || {}) : {}
        var policy = payload["ipc-accept-policy"]
            || payload.ipc_accept_policy
            || payload
        root.adoptVerboseLogging(payload)
        _verboseParkedChange = _parkedChangeOf(parked, "verbose-logging-change")
        root.adoptConnTraceLog(payload)
        _connTraceParkedChange = _parkedChangeOf(parked, "conn-trace-ndjson-change")

        var ctGui = payload["conn-trace-gui"]
        if (ctGui === undefined) ctGui = payload.conn_trace_gui
        if (!parked.hasOwnProperty("conn-trace-gui"))
            _stabilityDraftConnTraceGui = !!ctGui

        // Cache refresh cadence (seconds). Absent → 5-min default.
        // Clamp defensively to the SSOT range in case an older/edited value
        // arrives out of bounds.
        var refresh = payload["cache-refresh-interval-secs"]
        if (refresh === undefined) refresh = payload.cache_refresh_interval_secs
        var refreshN = Number(refresh)
        if (!isFinite(refreshN) || refreshN <= 0) refreshN = 300
        if (!parked.hasOwnProperty("cache-refresh-interval-secs"))
            _stabilityDraftCacheRefreshSecs =
                Math.max(60, Math.min(86400, Math.round(refreshN)))

        // The administrator's rule-edit lock rides the same DTO. This panel
        // does not display or write it — it only forwards it to the window so
        // the Rules section knows to render read-only.
        if (typeof root.adoptRuleEditPermission === "function")
            root.adoptRuleEditPermission(payload)

        var kind = String(policy["kind"] || policy.kind || "recoverable")
        if (!parked.hasOwnProperty("ipc-accept-policy"))
            _stabilityDraftIsCritical = (kind === "critical")
        if (!_stabilityDraftIsCritical) {
            var mr = Number(policy["max-restarts"] || policy.max_restarts || 20)
            var bb = Number(policy["backoff-base-ms"] || policy.backoff_base_ms || 100)
            var bc = Number(policy["backoff-cap-ms"] || policy.backoff_cap_ms || 5000)
            _stabilityDraftMaxRestarts = mr
            _stabilityDraftBackoffBaseMs = bb
            _stabilityDraftBackoffCapSec = Math.max(1, Math.round(bc / 1000))
        }
        // A live read always wins — and refreshes the display mirror the
        // service-stopped seed below reads back.
        _rememberStabilityFromPayload(payload)
        _stabilityDirty = false
        _stabilityErrorCode = ""
        if (typeof root.setUnsavedChanges === "function") {
            root.setUnsavedChanges("diagnostics-logs", false)
        }
    }

    /// Wire keys of the stability config this panel owns. Copied into the
    /// display mirror on every successful read so a service-stopped launch shows
    /// the user's real values rather than the QML literal drafts.
    readonly property var _mirroredStabilityKeys: [
        "ipc-accept-policy", "conn-trace-gui", "cache-refresh-interval-secs"
    ]

    function _rememberStabilityFromPayload(payload) {
        if (!payload || typeof root._rememberServiceValues !== "function") return
        var remembered = {}
        for (var i = 0; i < group._mirroredStabilityKeys.length; i += 1) {
            var key = group._mirroredStabilityKeys[i]
            if (payload.hasOwnProperty(key)) remembered[key] = payload[key]
        }
        root._rememberServiceValues("stability", remembered)
    }

    /// Seed the drafts from what is known offline when the live read cannot
    /// land: a parked intent (edited while the service was down, not yet
    /// delivered) outranks the mirror of the service's last reported values.
    /// Without this the panel sat at its QML literals and the user read that as
    /// "my settings were lost". Read-only — nothing is pushed from here.
    function _seedStabilityFromOfflineSources() {
        var parked = (typeof root._readPendingOffline === "function")
            ? (root._readPendingOffline()["stability"] || {}) : {}
        var mirror = (typeof root._readServiceMirror === "function")
            ? (root._readServiceMirror()["stability"] || {}) : {}
        var source = null
        _verboseParkedChange = _parkedChangeOf(parked, "verbose-logging-change")
        _connTraceParkedChange = _parkedChangeOf(parked, "conn-trace-ndjson-change")
        for (var i = 0; i < group._mirroredStabilityKeys.length; i += 1) {
            var key = group._mirroredStabilityKeys[i]
            source = parked.hasOwnProperty(key)
                ? parked : (mirror.hasOwnProperty(key) ? mirror : null)
            if (source === null) continue
            var value = Pure.stabilityEffective(source, key)
            if (key === "conn-trace-gui") _stabilityDraftConnTraceGui = value
            else if (key === "cache-refresh-interval-secs") _stabilityDraftCacheRefreshSecs = value
            else if (key === "ipc-accept-policy") {
                _stabilityDraftIsCritical = (String(value.kind) === "critical")
                if (!_stabilityDraftIsCritical) {
                    _stabilityDraftMaxRestarts = Number(value["max-restarts"])
                    _stabilityDraftBackoffBaseMs = Number(value["backoff-base-ms"])
                    _stabilityDraftBackoffCapSec =
                        Math.max(1, Math.round(Number(value["backoff-cap-ms"]) / 1000))
                }
            }
        }
        // The seed is a DISPLAY restore, not an edit: leave the dirty flag alone
        // so it cannot arm an unintended write of these values back out.
    }

    function _fetchStabilityConfig() {
        if (!root.stabilityAnyKeySupported) return
        var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
        if (!root.bridgeAvailable
                || bridge === null
                || typeof bridge.rpcServiceStabilityConfigGet !== "function") {
            _stabilityErrorCode = "bridge-unavailable"
            _seedStabilityFromOfflineSources()
            return
        }
        _stabilityLoading = true
        _stabilityErrorCode = ""
        // The flag above is cleared by the callback and by nothing else, so
        // leaving here without one registered has to be impossible: a stuck
        // flag refuses every later save of this panel without saying a word.
        try {
            var corr = bridge.rpcServiceStabilityConfigGet()
            root.rpc.registerRpcCallback(corr,
                function(ok, payload, errorCode, errorMessage) {
                    group._stabilityLoading = false
                    if (!ok) {
                        group._stabilityErrorCode = String(errorCode || "unknown")
                        // The service is present but did not answer (stopped
                        // mid-flight, RPC refused): show what is known offline
                        // instead of leaving the drafts at the QML literals.
                        group._seedStabilityFromOfflineSources()
                        return
                    }
                    group._applyStabilityFromPayload(payload || {})
                })
        } catch (e) {
            console.log("_fetchStabilityConfig: the read could not be issued:", e)
            _stabilityLoading = false
            _stabilityErrorCode = "gui-internal"
            _seedStabilityFromOfflineSources()
        }
    }

    // Wording lives on `root` (`verboseLoggingChangeLabel` /
    // `verboseLoggingStateText`) so the Logs tab banner reads the exact same
    // formatter instead of a second copy.
    function _verboseStateText() { return root.verboseLoggingStateText(_verboseNowMs) }

    function _resetStabilityToDefaults() {
        _stabilityDraftIsCritical = false
        _stabilityDraftMaxRestarts = 20
        _stabilityDraftBackoffBaseMs = 100
        _stabilityDraftBackoffCapSec = 5
        // The log windows are live, not drafted: Reset leaves them alone.
        _stabilityDraftConnTraceGui = true
        _markStabilityDirty()
    }

    function _stabilitySaveErrorText() {
        if (_stabilityErrorCode === "") return ""
        var lbl = (typeof root.ipcErrorLabel === "function")
            ? root.ipcErrorLabel(_stabilityErrorCode)
            : _stabilityErrorCode
        return root.tr("settings.diagnostics.service-stability.save-failed",
            "Save failed") + ": " + lbl
    }

    /// Wire shape of the IPC accept policy built from the current drafts.
    /// Shared by the live Save and the offline park so both send the same thing.
    function _buildAcceptPolicy() {
        if (_stabilityDraftIsCritical) return { "kind": "critical" }
        return {
            "kind": "recoverable",
            "max-restarts": _stabilityDraftMaxRestarts,
            "backoff-base-ms": _stabilityDraftBackoffBaseMs,
            "backoff-cap-ms": _stabilityDraftBackoffCapSec * 1000
        }
    }

    function _saveStabilityConfig(onComplete) {
        if (!_stabilityClientValid || _stabilityLoading) {
            if (typeof onComplete === "function") onComplete(false)
            return
        }
        // Service stopped: park the drafts the same way the routing toggles do,
        // so the panel's settings can be armed BEFORE the service is started and
        // are offered for delivery on the connect edge. Previously the write
        // simply failed with "bridge unavailable" and the user's ticks were lost.
        // Only the keys this OS's service applies, parked or sent alike.
        var patch = root.stabilityPatchForPlatform({
            "ipc-accept-policy": _buildAcceptPolicy(),
            "conn-trace-gui": _stabilityDraftConnTraceGui,
            "cache-refresh-interval-secs": _stabilityDraftCacheRefreshSecs
        })
        if (!root._routingBackendConnected()) {
            try {
                for (var key in patch)
                    root._recordOfflineRoutingIntent("stability", key, patch[key])
            } catch (e) {
                // Reporting the failure keeps the drafts dirty and the guard
                // honest; swallowing it would park nothing and claim a save.
                console.log("_saveStabilityConfig: parking the offline intent failed:", e)
                _stabilityErrorCode = "gui-internal"
                if (typeof onComplete === "function") onComplete(false)
                return
            }
            _stabilityDirty = false
            _stabilityJustSaved = true
            _stabilityErrorCode = ""
            if (typeof root.setUnsavedChanges === "function") {
                root.setUnsavedChanges("diagnostics-logs", false)
            }
            if (typeof onComplete === "function") onComplete(true)
            return
        }
        _stabilityLoading = true
        _stabilityErrorCode = ""
        // One clobber-safe writer. Send ONLY the Diagnostics-owned
        // fields; the merge-on-Get preserves the Routing-owned ones.
        try {
            root.applyServiceStabilityPatch(patch, function(ok, code, payload) {
                group._stabilityLoading = false
                if (!ok) {
                    group._stabilityErrorCode = (code === "") ? "unknown" : code
                    if (typeof onComplete === "function") onComplete(false)
                    return
                }
                // Set response echoes the DTO directly (same shape as Get).
                group._applyStabilityFromPayload(payload || {})
                group._stabilityJustSaved = true
                if (typeof onComplete === "function") onComplete(true)
            }, "user:diagnostics-save")
        } catch (e) {
            // Same reason as the read above: the loading flag has no other
            // owner, and a panel that refuses to save in silence is worse than
            // one that says why.
            console.log("_saveStabilityConfig: the write could not be issued:", e)
            _stabilityLoading = false
            _stabilityErrorCode = "gui-internal"
            if (typeof onComplete === "function") onComplete(false)
        }
    }

    // Idle-commit for this panel's drafts. There is no local Save button any
    // more: the drafts reach the service through the global footer Apply, the
    // navigation guard, and this timer once the user has stopped editing.
    // The panel is only offered for autosave when the draft is actually valid
    // and no write is already in flight.
    property PanelAutosaveController _autosave: PanelAutosaveController {
        root: group.root
        dirty: group._stabilityDirty
            && group._stabilityClientValid
            && !group._stabilityLoading
        intervalSecs: group.root.uiRevision >= 0
            ? Number(group.root.prefs.settingsAutosaveSecs || 60) : 60
        onDue: group._saveStabilityConfig()
    }

    // Service-backed controls: re-read the live configuration whenever the
    // backend connection comes back. Without this the panel kept whatever
    // defaults it drew while the service was stopped, and a later Save wrote
    // those stale drafts back — silently turning OFF settings that were already
    // enabled on the service.
    property Connections _backendReload: Connections {
        target: group.root
        function onBackendStatusChanged() {
            if (group.root._routingBackendConnected() && !group._stabilityDirty) {
                group._fetchStabilityConfig()
            }
        }
        // Both of these end with the service holding different values than the
        // read that drew this panel, and this panel had neither handler: the
        // "verbose service logging" checkbox stayed unticked for a whole
        // session while the service was in fact logging verbosely, because the
        // connect-time read landed before the parked change was applied and
        // nothing re-read afterwards.
        function onOfflinePendingApplied() {
            if (!group._stabilityDirty) group._fetchStabilityConfig()
        }
        function onServiceIntentReplayed() {
            if (!group._stabilityDirty) group._fetchStabilityConfig()
        }
        // A restarted service may hold a different trace or verbose window, or
        // a forced trace, and its pushes in between were lost.
        function onPushGapReread() {
            if (!group._stabilityDirty) group._fetchStabilityConfig()
        }
    }

    onVisibleChanged: if (visible) root.refreshDiagnosticsOnPageOpen()
    Component.onCompleted: {
        root.refreshDiagnosticsOnPageOpen()
        _fetchStabilityConfig()
        // Register a Save-and-continue callback so UnsavedChangesGuard
        // can offer the third button. The closure captures `group`
        // (the GroupBox) so the callback survives instance lifetime.
        if (typeof root.setSaveCallback === "function") {
            root.setSaveCallback("diagnostics-logs",
                function(onDone) { group._saveStabilityConfig(onDone) })
        }
        // Paired revert callback — on Discard the guard re-fetches the
        // persisted policy from the service so the draft fields in
        // this panel snap back to whatever is actually saved, instead
        // of lingering at the abandoned numbers.
        if (typeof root.setRevertCallback === "function") {
            root.setRevertCallback("diagnostics-logs",
                function() { group._fetchStabilityConfig() })
        }
    }
    Component.onDestruction: {
        if (typeof root.setSaveCallback === "function") {
            root.setSaveCallback("diagnostics-logs", null)
        }
        if (typeof root.setRevertCallback === "function") {
            root.setRevertCallback("diagnostics-logs", null)
        }
    }

    ColumnLayout {
        anchors.left: parent.left
        anchors.right: parent.right
        spacing: root.uiTheme.spacingMd

        RowLayout {
            Layout.fillWidth: true
            spacing: root.uiTheme.spacingSm
            Image {
                Layout.preferredWidth: 20
                Layout.preferredHeight: 20
                source: root.uiIconSource("diagnostics")
                sourceSize.width: 20
                sourceSize.height: 20
                fillMode: Image.PreserveAspectFit
                asynchronous: true
            }
            Label {
                Layout.fillWidth: true
                text: root.tr("diag.section.subtitle",
                    "Log storage, audit trail, and diagnostic mode settings")
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
            }
        }

        // Security-audit viewing tab (professional users). Default off. This
        // only controls whether the read-only Audit tab appears in the Logs
        // view; the audit trail is always recorded regardless of this setting.
        ColumnLayout {
            Layout.fillWidth: true
            spacing: root.uiTheme.spacingXxs
            CheckBox {
                id: showAuditTabBox
                property string searchTargetId: "setting.settings.diagnostics.show-audit-tab.label"
                Layout.fillWidth: true
                onToggled: {
                    root.updatePrefs({ showAuditTab: checked })
                    root.emitPrefs()
                }
                // A declarative `checked:` binding is destroyed by the first
                // user click; a Binding element keeps re-asserting from prefs
                // so external changes (reset, round-trip) stay reflected.
                Binding {
                    target: showAuditTabBox
                    property: "checked"
                    value: root.uiRevision >= 0 ? !!root.prefs.showAuditTab : false
                }
                text: root.tr("settings.diagnostics.show-audit-tab.label",
                    "Show security audit tab")
                contentItem: Text {
                    text: showAuditTabBox.text
                    leftPadding: showAuditTabBox.indicator.width
                        + showAuditTabBox.spacing
                    verticalAlignment: Text.AlignVCenter
                    wrapMode: Text.WordWrap
                    color: root.textColor
                }
                Accessible.role: Accessible.CheckBox
                Accessible.name: text
            }
            Label {
                Layout.fillWidth: true
                Layout.leftMargin: root.uiTheme.spacingLg
                text: root.tr("settings.diagnostics.show-audit-tab.help",
                    "The security audit trail is always recorded, regardless of this setting. This only shows or hides the audit viewing tab in the Logs view.")
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
            }
        }

        // Storage health panel
        Frame {
            Layout.fillWidth: true
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm - root.uiTheme.spacingXxs
                RowLayout {
                    Layout.fillWidth: true
                    Image {
                        Layout.preferredWidth: 18
                        Layout.preferredHeight: 18
                        source: root.uiIconSource("icon_audit_trail")
                        sourceSize.width: 18
                        sourceSize.height: 18
                        fillMode: Image.PreserveAspectFit
                        asynchronous: true
                    }
                    Label {
                        Layout.fillWidth: true
                        text: root.tr("diag.audit.title", "Audit trail")
                        color: root.textColor
                        font.bold: true
                    }
                    Label {
                        text: auditChain.verified === false
                            ? root.tr("diag.audit.chain-warning", "Hash chain warning")
                            : root.tr("diag.audit.chain-verified", "Hash chain verified")
                        color: auditChain.verified === false ? root.uiTheme.colorAccent : root.mutedTextColor
                    }
                }
                Label {
                    Layout.fillWidth: true
                    text: root.tr("diag.storage-health.logs-size", "Log storage: {size}")
                        .replace("{size}", group.formatBytes(storageHealth.logsSizeBytes))
                    color: root.textColor
                    wrapMode: Text.WordWrap
                }
                Label {
                    Layout.fillWidth: true
                    text: root.tr("diag.storage-health.audit-size", "Audit storage: {size}")
                        .replace("{size}", group.formatBytes(storageHealth.auditSizeBytes))
                    color: root.textColor
                    wrapMode: Text.WordWrap
                }
                Label {
                    Layout.fillWidth: true
                    text: root.tr("diag.storage-health.log-files", "{count} log file(s)")
                        .replace("{count}", String(storageHealth.logFileCount || 0))
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                }
                Label {
                    Layout.fillWidth: true
                    visible: Number(storageHealth.droppedEvents || 0) > 0
                    text: root.tr("diag.storage-health.dropped-events", "{count} event(s) dropped")
                        .replace("{count}", String(storageHealth.droppedEvents || 0))
                    color: root.uiTheme.colorAccent
                    wrapMode: Text.WordWrap
                }
                Label {
                    Layout.fillWidth: true
                    visible: storageHealth.lastCleanup !== undefined && storageHealth.lastCleanup !== ""
                    // Unix milliseconds, shown in the OS regional date/time format.
                    text: root.tr("diag.storage-health.last-cleanup", "Last cleanup: {time}")
                        .replace("{time}", Number(storageHealth.lastCleanup) > 0
                            ? Qt.formatDateTime(new Date(Number(storageHealth.lastCleanup)),
                                                Qt.locale().dateTimeFormat(Locale.ShortFormat))
                            : "-")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                }
                Label {
                    Layout.fillWidth: true
                    visible: storageHealth.dirWritable === false
                    text: root.tr("diag.storage-health.dir-not-writable", "Log directory is not writable")
                    color: root.uiTheme.colorAccent
                    wrapMode: Text.WordWrap
                }
            }
        }

        // The user's own connection history.
        ConnHistorySettings {
            root: group.root
        }

        // Retention controls
        GroupBox {
            title: root.tr("diag.retention.section-title", "Retention settings")
            Layout.fillWidth: true
            // Populate from the authoritative persisted config on open.
            // Capture the context-default baseline first so the Apply button
            // is not spuriously enabled during the fetch round-trip; the
            // fetch response (if any) recaptures it with authoritative values.
            Component.onCompleted: {
                group._captureLogRetentionBaseline()
                group._fetchLogRetentionConfig()
            }
            GridLayout {
                anchors.left: parent.left
                anchors.right: parent.right
                columns: 3
                columnSpacing: root.uiTheme.spacingMd
                rowSpacing: root.uiTheme.spacingSm

                Label {
                    text: root.uiRevision >= 0 ? root.tr("diag.retention.logs-max-age-label", "Keep logs for") : ""
                    color: root.textColor
                }
                ThemedSpinBox {
                    id: logsMaxAge
                    property string searchTargetId: "setting.diag.retention.logs-max-age-label"
                    accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.retention.logs-max-age-label", "Keep logs for") : ""
                    theme: root.uiTheme
                    Layout.preferredWidth: 140
                    Layout.minimumWidth: 140
                    from: 1
                    to: 3650
                    value: group.defaultLogsMaxAgeDays
                    editable: true
                    ToolTip.visible: hovered
                    ToolTip.delay: 400
                    ToolTip.text: "1–3650"
                }
                Label {
                    text: root.uiRevision >= 0 ? root.tr("diag.retention.logs-max-age-unit", "days") : ""
                    color: root.mutedTextColor
                    Layout.preferredWidth: 100
                }

                Label {
                    text: root.uiRevision >= 0 ? root.tr("diag.retention.logs-max-size-label", "Maximum log storage") : ""
                    color: root.textColor
                }
                ThemedSpinBox {
                    id: logsMaxSize
                    property string searchTargetId: "setting.diag.retention.logs-max-size-label"
                    accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.retention.logs-max-size-label", "Maximum log storage") : ""
                    theme: root.uiTheme
                    Layout.preferredWidth: 140
                    Layout.minimumWidth: 140
                    from: 1
                    // Cap depends on the unit. KB → 1024*1024, MB → 1024.
                    // GB is no longer offered as a unit, so the upper bound
                    // collapses to a sensible storage budget at all times.
                    to: logsSizeUnitCombo.currentIndex === 0 ? 1048576 : 1024
                    value: group.defaultLogsMaxSizeMb
                    editable: true
                    ToolTip.visible: hovered
                    ToolTip.delay: 400
                    ToolTip.text: "1–" + (logsSizeUnitCombo.currentIndex === 0 ? "1048576" : "1024")
                }
                ThemedComboBox {
                    id: logsSizeUnitCombo
                    accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.retention.logs-max-size-label", "Maximum log storage") : ""
                    theme: root.uiTheme
                    Layout.preferredWidth: 100
                    Layout.minimumWidth: 100
                    model: [ "kb", "mb" ]
                    function unitLabel(id) { return root.tr("diag.retention.size-unit." + id, id.toUpperCase()) }
                    labelResolver: function(item) { return logsSizeUnitCombo.unitLabel(item) }
                    displayText: root.uiRevision >= 0 && currentIndex >= 0
                        ? unitLabel(model[currentIndex]) : ""
                    currentIndex: 1
                    popup.width: root.comboPopupWidth(logsSizeUnitCombo, model, "",
                        function(item) { return logsSizeUnitCombo.unitLabel(item) })
                }

                Label {
                    text: root.uiRevision >= 0 ? root.tr("diag.retention.audit-max-age-label", "Keep audit trail for") : ""
                    color: root.textColor
                }
                ThemedSpinBox {
                    id: auditMaxAge
                    property string searchTargetId: "setting.diag.retention.audit-max-age-label"
                    accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.retention.audit-max-age-label", "Keep audit trail for") : ""
                    theme: root.uiTheme
                    Layout.preferredWidth: 140
                    Layout.minimumWidth: 140
                    // The service refuses less than 30 days; a lower bound here
                    // would let the whole retention save be rejected.
                    from: 30
                    to: 3650
                    value: group.defaultAuditMaxAgeDays
                    editable: true
                    ToolTip.visible: hovered
                    ToolTip.delay: 400
                    ToolTip.text: "30–3650"
                }
                Label {
                    text: root.uiRevision >= 0 ? root.tr("diag.retention.audit-max-age-unit", "days") : ""
                    color: root.mutedTextColor
                    Layout.preferredWidth: 100
                }

                Label {
                    text: root.uiRevision >= 0 ? root.tr("diag.retention.audit-max-size-label", "Maximum audit storage") : ""
                    color: root.textColor
                }
                ThemedSpinBox {
                    id: auditMaxSize
                    property string searchTargetId: "setting.diag.retention.audit-max-size-label"
                    accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.retention.audit-max-size-label", "Maximum audit storage") : ""
                    theme: root.uiTheme
                    Layout.preferredWidth: 140
                    Layout.minimumWidth: 140
                    // Floor is the service's 10 MiB, in the chosen unit.
                    from: auditSizeUnitCombo.currentIndex === 0 ? 10240 : 10
                    // Cap depends on the unit, exactly as the log budget above:
                    // one cap for a number whose unit varies bounds nothing.
                    to: auditSizeUnitCombo.currentIndex === 0 ? 1048576 : 1024
                    value: group.defaultAuditMaxSizeMb
                    editable: true
                    ToolTip.visible: hovered
                    ToolTip.delay: 400
                    ToolTip.text: (auditSizeUnitCombo.currentIndex === 0 ? "10240" : "10")
                        + "–" + (auditSizeUnitCombo.currentIndex === 0 ? "1048576" : "1024")
                }
                ThemedComboBox {
                    id: auditSizeUnitCombo
                    accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.retention.audit-max-size-label", "Maximum audit storage") : ""
                    theme: root.uiTheme
                    Layout.preferredWidth: 100
                    Layout.minimumWidth: 100
                    model: [ "kb", "mb" ]
                    function unitLabel(id) { return root.tr("diag.retention.size-unit." + id, id.toUpperCase()) }
                    labelResolver: function(item) { return auditSizeUnitCombo.unitLabel(item) }
                    displayText: root.uiRevision >= 0 && currentIndex >= 0
                        ? unitLabel(model[currentIndex]) : ""
                    currentIndex: 1
                    popup.width: root.comboPopupWidth(auditSizeUnitCombo, model, "",
                        function(item) { return auditSizeUnitCombo.unitLabel(item) })
                }

                Item { Layout.columnSpan: 2; Layout.fillWidth: true }
                ThemedButton {
                    theme: root.uiTheme
                    Layout.alignment: Qt.AlignRight
                    text: root.tr("diag.retention.apply-button", "Apply")
                    icon.source: root.uiIconSource("apply")
                    enabled: !group._logRetentionApplying && group._logRetentionDirty
                    // Persist through settings.log-retention.set.
                    onClicked: group._applyLogRetention()
                }
            }
        }

        // Archive export. The export is handed
        // to `rpcDiagnosticsExportArchive`; the service builds a zip in
        // the per-user `archives/` directory (Transport A — service
        // owns the location). The folder field is now read-only and
        // reflects the LAST returned archive path; "Open folder" opens
        // the parent directory in Explorer. No wire-level cancel is
        // supported, so the Cancel button is gone.
        Frame {
            Layout.fillWidth: true
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm
                Label {
                    text: root.tr("diag.archive.title", "Diagnostic archive export")
                    color: root.textColor
                    font.bold: true
                }
                Label {
                    Layout.fillWidth: true
                    text: root.tr("diag.archive.service-owned-note",
                        "The archive is saved in the service archives directory (per-user).")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                }
                // Privacy tier picker — driven by root.diagnosticsArchiveRedactionLevel
                // (shared with the Diagnostics-section export surface) and forwarded
                // as the 4th arg to rpcDiagnosticsExportArchive. The Binding elements
                // re-assert `checked` from the shared source of truth even after a
                // click breaks the plain binding, so a change on the twin surface
                // is reflected here.
                Label {
                    text: root.tr("diag.archive.level.label", "Detail level")
                    color: root.textColor
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    ButtonGroup { id: archiveLevelGroup }
                    ThemedRadioButton {
                        theme: root.uiTheme
                        id: archiveLevelStandardRadio
                        text: root.tr("diag.archive.level.standard", "Standard (recommended)")
                        ButtonGroup.group: archiveLevelGroup
                        onClicked: group.root.setDiagnosticsArchiveRedactionLevel("standard")
                        Binding {
                            target: archiveLevelStandardRadio
                            property: "checked"
                            value: group.root.diagnosticsArchiveRedactionLevel === "standard"
                        }
                    }
                    ThemedRadioButton {
                        theme: root.uiTheme
                        id: archiveLevelDiagnosticsRadio
                        text: root.tr("diag.archive.level.diagnostics", "Full diagnostics")
                        ButtonGroup.group: archiveLevelGroup
                        onClicked: group.root.setDiagnosticsArchiveRedactionLevel("diagnostics")
                        Binding {
                            target: archiveLevelDiagnosticsRadio
                            property: "checked"
                            value: group.root.diagnosticsArchiveRedactionLevel === "diagnostics"
                        }
                    }
                    Item { Layout.fillWidth: true }
                }
                Label {
                    Layout.fillWidth: true
                    text: root.tr("diag.archive.level.caption",
                        "Full diagnostics adds extra cache, storage and decision detail and is less redacted. Only share it with support.")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                }
                // Session-only log scope (default ON). A plain `checked`
                // binding would be destroyed by the first click, so a change on
                // the twin surface would stop being reflected here; a Binding
                // element keeps re-asserting from the shared persisted value.
                CheckBox {
                    id: archiveSessionOnlyBox
                    Layout.fillWidth: true
                    Binding {
                        target: archiveSessionOnlyBox
                        property: "checked"
                        value: group.root.diagnosticsArchiveSessionOnly
                    }
                    onToggled: group.root.setDiagnosticsArchiveSessionOnly(checked)
                    text: root.tr("diag.archive.session-only",
                        "Only logs from the current session")
                    contentItem: Text {
                        text: archiveSessionOnlyBox.text
                        leftPadding: archiveSessionOnlyBox.indicator.width
                            + archiveSessionOnlyBox.spacing
                        verticalAlignment: Text.AlignVCenter
                        wrapMode: Text.WordWrap
                        color: root.textColor
                    }
                    Accessible.role: Accessible.CheckBox
                    Accessible.name: text
                }
                Label {
                    Layout.fillWidth: true
                    text: root.tr("diag.archive.session-only-caption",
                        "Skips log entries from previous days: the archive includes everything since the start of the day this session began, so app or service restarts during the day do not cut the history. Uncheck for the full log history.")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                }
                ThemedTextField {
                    id: archiveFolderField
                    accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.archive.folder-label", "Save folder") : ""
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    readOnly: true
                    enabled: false
                    placeholderText: root.tr("diag.archive.path-placeholder",
                        "No archive exported yet")
                    text: exportState.lastArchivePath
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    ThemedButton {
                        property string searchTargetId: "action.archive-export"
                        theme: root.uiTheme
                        enabled: !exportState.busy
                        text: root.tr("diag.logs.export-button", "Export diagnostic archive")
                        icon.source: root.uiIconSource("export")
                        onClicked: exportState.start()
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        enabled: exportState.lastArchiveDir !== ""
                        text: root.tr("action.open-folder", "Open folder")
                        icon.source: root.uiIconSource("open-file")
                        onClicked: {
                            if (exportState.lastArchiveDir === "") return
                            root.openOwnFolder(Pure.localFolderUrl(exportState.lastArchiveDir))
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        text: exportState.message
                        color: exportState.failed ? root.uiTheme.colorAccent : root.mutedTextColor
                        wrapMode: Text.WordWrap
                    }
                }
                ProgressBar {
                    Layout.fillWidth: true
                    visible: exportState.busy
                    indeterminate: true
                }
            }
        }

        // Clear logs action
        RowLayout {
            Layout.fillWidth: true
            spacing: root.uiTheme.spacingSm
            ThemedButton {
                property string searchTargetId: "action.clear-logs"
                theme: root.uiTheme
                text: root.tr("diag.logs.clear-button", "Clear logs")
                icon.source: root.uiIconSource("icon_log_clear")
                onClicked: clearLogsConfirm.open()
            }
            Item { Layout.fillWidth: true }
        }

        // Service stability config sub-panel. RPC
        // round-trip via rpcServiceStabilityConfigGet/Set (bridge ops
        // settings.service-stability.get / .set). Wire shape:
        // { "ipc-accept-policy": { "kind": "recoverable",
        //   "max-restarts": N, "backoff-base-ms": N, "backoff-cap-ms": N } }
        // or { "ipc-accept-policy": { "kind": "critical" } }.
        // Same card, same title, nothing to operate: the group is named so the
        // user can tell it apart from a screen that simply failed to load.
        Frame {
            Layout.fillWidth: true
            visible: root.verboseLoggingSupported
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            // Verbose service logging: a window that ends by itself, chosen
            // here and nowhere else. Applied live (no restart) outside the
            // draft/Save flow; the closed box shows what the service runs. Its
            // own card: a service may apply it without the rest of stability.
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingXxs
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    Label {
                        text: root.tr("settings.diagnostics.service-stability.verbose.label",
                            "Verbose service logging")
                        color: root.textColor
                        Layout.alignment: Qt.AlignVCenter
                    }
                    LogWindowDurationCombo {
                        id: verboseLoggingCombo
                        property string searchTargetId: "setting.settings.diagnostics.service-stability.verbose.label"
                        root: group.root
                        theme: group.root.uiTheme
                        labelFor: function(change) { return group.root.verboseLoggingChangeLabel(change) }
                        Layout.fillWidth: true
                        Layout.maximumWidth: 420
                        currentIndex: {
                            if (group._verboseParkedChange !== "")
                                return Pure.LOG_WINDOW_CHANGES.indexOf(group._verboseParkedChange)
                            if (group.root.serviceVerboseLoggingMode === "until-restart") return 3
                            return group.root.serviceVerboseLoggingMode === "off" ? 0 : -1
                        }
                        displayText: group.root.uiRevision >= 0 ? group._verboseStateText() : ""
                        onActivated: function(index) {
                            var change = options[index]
                            if (!group.root._routingBackendConnected())
                                group._verboseParkedChange = change
                            group.root.applyVerboseLogging(change, "user:verbose-logging")
                        }
                        Accessible.name: group.root.tr(
                            "settings.diagnostics.service-stability.verbose.label",
                            "Verbose service logging") + ": " + displayText
                        ToolTip.visible: hovered
                        ToolTip.delay: 400
                        ToolTip.text: group.root.tr(
                            "settings.diagnostics.service-stability.verbose.tooltip",
                            "Adds debug events to the service log. Switches itself off when the chosen time runs out, even across a service restart; the \"until the service restarts\" choice ends at the next restart. Applies immediately.")
                    }
                }
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    text: root.tr(
                        "settings.diagnostics.service-stability.verbose.help",
                        "Useful for diagnosing rare problems. The log grows substantially while it is on, which is why it switches itself off.")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                }
                Timer {
                    interval: 20000
                    repeat: true
                    running: group.visible && root.serviceVerboseLoggingMode === "timed"
                    triggeredOnStart: true
                    onTriggered: {
                        group._verboseNowMs = Date.now()
                        // The service ends the window at this same moment.
                        if (group._verboseNowMs >= root.serviceVerboseLoggingUntilMs) {
                            root.serviceVerboseLoggingMode = "off"
                            root.serviceVerboseLoggingUntilMs = 0
                        }
                    }
                }
            }
        }

        // Where the service applies the trace switches without the rest of the
        // stability row they get a card of their own, saved like the row.
        Frame {
            Layout.fillWidth: true
            visible: !root.serviceStabilitySupported && root.supports("connTraceLog")
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm
                ConnTraceSwitches {
                    root: group.root
                    Layout.fillWidth: true
                    guiChecked: group._stabilityDraftConnTraceGui
                    logParkedChange: group._connTraceParkedChange
                    onGuiEdited: function(value) { group._editConnTraceGuiDraft(value) }
                    onLogChangeRequested: function(change) { group._requestConnTraceLog(change) }
                }
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    visible: group._stabilityErrorCode !== ""
                    color: root.uiTheme.colorAccent
                    wrapMode: Text.WordWrap
                    text: group._stabilitySaveErrorText()
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    Item { Layout.fillWidth: true }
                    Label {
                        visible: group._stabilityDirty && !group._stabilityLoading
                        color: root.mutedTextColor
                        text: root.tr(
                            "settings.autosave.pending", "Unsaved — saving shortly")
                    }
                    Label {
                        visible: group._stabilityJustSaved
                            && group._stabilityErrorCode === ""
                            && !group._stabilityDirty
                        color: root.uiTheme.colorAccent
                        text: root.tr(
                            "settings.diagnostics.service-stability.saved", "Saved")
                    }
                }
            }
        }

        Frame {
            Layout.fillWidth: true
            visible: !root.serviceStabilitySupported
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm
                Label {
                    Layout.fillWidth: true
                    text: root.tr("settings.diagnostics.service-stability.title",
                        "Service stability")
                    color: root.textColor
                    font.bold: true
                }
                Label {
                    Layout.fillWidth: true
                    text: root.platformUnsupportedText
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                }
            }
        }

        Frame {
            Layout.fillWidth: true
            visible: root.serviceStabilitySupported
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm
                // The whole ServiceStabilityConfig Save is admin-gated
                // (`ServiceStabilityConfigSet` requires elevation), so the
                // section title carries the shield to flag the elevated
                // round-trip up front — matching the rule-scope sub-block.
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    Image {
                        Layout.preferredWidth: 16
                        Layout.preferredHeight: 16
                        Layout.alignment: Qt.AlignVCenter
                        source: root.uiIconSource("shield")
                        sourceSize.width: 16
                        sourceSize.height: 16
                        fillMode: Image.PreserveAspectFit
                    }
                    Label {
                        Layout.fillWidth: true
                        text: root.tr("settings.diagnostics.service-stability.title",
                            "Service stability")
                        color: root.textColor
                        font.bold: true
                    }
                }
                Label {
                    Layout.fillWidth: true
                    text: root.tr("settings.diagnostics.service-stability.help",
                        "These options only affect the control channel (IPC). " +
                        "Network policy enforcement runs independently.")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                }

                GridLayout {
                    Layout.fillWidth: true
                    columns: 2
                    columnSpacing: root.uiTheme.spacingMd
                    rowSpacing: root.uiTheme.spacingXs

                    Label {
                        text: root.tr("settings.diagnostics.service-stability.ipc.policy.label",
                            "Control-channel failure policy")
                        color: root.textColor
                        Layout.alignment: Qt.AlignVCenter
                    }
                    ThemedComboBox {
                        id: stabilityPolicyCombo
                        property string searchTargetId: "setting.settings.diagnostics.service-stability.ipc.policy.label"
                        accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.diagnostics.service-stability.ipc.policy.label", "Control-channel failure policy") : ""
                        theme: root.uiTheme
                        Layout.preferredWidth: 340
                        // The model carries the wire-stable `kind` slug so the
                        // section never has to map indices → slugs manually.
                        model: [
                            { kind: "recoverable",
                              labelKey: "settings.diagnostics.service-stability.ipc.policy.recoverable.label",
                              labelFallback: "Recoverable (recommended)" },
                            { kind: "critical",
                              labelKey: "settings.diagnostics.service-stability.ipc.policy.critical.label",
                              labelFallback: "Critical (fail-fast)" }
                        ]
                        textRole: "labelKey"
                        labelResolver: function(item) {
                            if (!item) return ""
                            return root.tr(item.labelKey, item.labelFallback)
                        }
                        currentIndex: group._stabilityDraftIsCritical ? 1 : 0
                        displayText: {
                            var item = model[group._stabilityDraftIsCritical ? 1 : 0]
                            return root.tr(item.labelKey, item.labelFallback)
                        }
                        onActivated: function(index) {
                            var newCritical = (index === 1)
                            if (newCritical !== group._stabilityDraftIsCritical) {
                                group._stabilityDraftIsCritical = newCritical
                                group._markStabilityDirty()
                            }
                        }
                    }
                }

                Label {
                    Layout.fillWidth: true
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: group._stabilityDraftIsCritical
                        ? root.tr("settings.diagnostics.service-stability.ipc.policy.critical.help",
                            "Any control-channel failure puts the service into recovery mode. " +
                            "Policy enforcement halts until the operator restarts the service. " +
                            "Use for strict compliance scenarios.")
                        : root.tr("settings.diagnostics.service-stability.ipc.policy.recoverable.help",
                            "If the GUI ↔ service control channel fails, the supervisor restarts " +
                            "it automatically. Policy enforcement keeps running. After all retry " +
                            "attempts are exhausted, the GUI marks the channel as unavailable but " +
                            "the service continues operating.")
                }

                GridLayout {
                    Layout.fillWidth: true
                    visible: !group._stabilityDraftIsCritical
                    columns: 3
                    columnSpacing: root.uiTheme.spacingMd
                    rowSpacing: root.uiTheme.spacingXs

                    Label {
                        text: root.tr("settings.diagnostics.service-stability.ipc.max-restarts.label",
                            "Max restart attempts")
                        color: root.textColor
                        Layout.alignment: Qt.AlignVCenter
                    }
                    ThemedSpinBox {
                        property string searchTargetId: "setting.settings.diagnostics.service-stability.ipc.max-restarts.label"
                        accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.diagnostics.service-stability.ipc.max-restarts.label", "Max restart attempts") : ""
                        theme: root.uiTheme
                        Layout.preferredWidth: 140
                        editable: true
                        from: 1; to: 100
                        value: group._stabilityDraftMaxRestarts
                        onValueModified: {
                            group._stabilityDraftMaxRestarts = value
                            group._markStabilityDirty()
                        }
                    }
                    Label {
                        text: "(1–100)"
                        color: root.mutedTextColor
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        Layout.alignment: Qt.AlignVCenter
                    }

                    Label {
                        text: root.tr("settings.diagnostics.service-stability.ipc.backoff-base.label",
                            "Initial backoff (ms)")
                        color: root.textColor
                        Layout.alignment: Qt.AlignVCenter
                    }
                    ThemedSpinBox {
                        id: stabilityBackoffBaseField
                        property string searchTargetId: "setting.settings.diagnostics.service-stability.ipc.backoff-base.label"
                        accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.diagnostics.service-stability.ipc.backoff-base.label", "Initial backoff (ms)") : ""
                        theme: root.uiTheme
                        Layout.preferredWidth: 140
                        editable: true
                        from: 50; to: 5000
                        stepSize: 50
                        value: group._stabilityDraftBackoffBaseMs
                        onValueModified: {
                            group._stabilityDraftBackoffBaseMs = value
                            group._markStabilityDirty()
                        }
                    }
                    Label {
                        text: "(50–5000)"
                        color: root.mutedTextColor
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        Layout.alignment: Qt.AlignVCenter
                    }

                    Label {
                        text: root.tr("settings.diagnostics.service-stability.ipc.backoff-cap.label",
                            "Max backoff (s)")
                        color: root.textColor
                        Layout.alignment: Qt.AlignVCenter
                    }
                    ThemedSpinBox {
                        id: stabilityBackoffCapField
                        property string searchTargetId: "setting.settings.diagnostics.service-stability.ipc.backoff-cap.label"
                        accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.diagnostics.service-stability.ipc.backoff-cap.label", "Max backoff (s)") : ""
                        theme: root.uiTheme
                        Layout.preferredWidth: 140
                        editable: true
                        from: 1; to: 60
                        value: group._stabilityDraftBackoffCapSec
                        onValueModified: {
                            group._stabilityDraftBackoffCapSec = value
                            group._markStabilityDirty()
                        }
                    }
                    Label {
                        text: "(1–60)"
                        color: root.mutedTextColor
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        Layout.alignment: Qt.AlignVCenter
                    }
                }

                // Client-side cross-field validation hint. Mirrors the
                // server-side check in `validate_recoverable_params`
                // (cap_ms ≥ base_ms) so the user does not have to hit
                // Save to learn about an invalid combination.
                Label {
                    Layout.fillWidth: true
                    visible: !group._stabilityDraftIsCritical && !group._stabilityClientValid
                    color: root.uiTheme.colorAccent
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: root.tr(
                        "settings.diagnostics.service-stability.ipc.cap-below-base",
                        "Max backoff must be greater than or equal to initial backoff.")
                }

                // The rule-enforcement-scope and pause/stop
                // routing-policy controls MOVED to Routing settings
                // ("System-level routing"), where they apply-on-change through
                // the shared clobber-safe service-stability writer. See
                // RoutingSettings.qml.

                // FQDN cache refresh cadence. How often a routed
                // site's IPs are re-resolved (minutes). The last-known-good
                // address is HELD between refreshes and on failure, so this only
                // controls freshness, not retention. SpinBox is limited to
                // 1 min..24 h; the service re-clamps to the same range.
                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.topMargin: root.uiTheme.spacingSm
                    spacing: root.uiTheme.spacingXxs

                    Label {
                        Layout.fillWidth: true
                        text: root.tr(
                            "settings.diagnostics.cache-refresh.heading",
                            "Address cache refresh")
                        font.pixelSize: root.uiTheme.baseFontSizePx
                        font.bold: true
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: root.uiTheme.spacingSm
                        Label {
                            text: root.tr(
                                "settings.diagnostics.cache-refresh.label",
                                "Re-resolve routed sites every")
                            color: root.mutedTextColor
                            font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        }
                        ThemedSpinBox {
                            id: cacheRefreshSpin
                            property string searchTargetId: "setting.settings.diagnostics.cache-refresh.label"
                            accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.diagnostics.cache-refresh.label", "Re-resolve routed sites every") : ""
                            theme: root.uiTheme
                            editable: true
                            from: group._cacheRefreshMinMinutes
                            to: group._cacheRefreshMaxMinutes
                            stepSize: 1
                            value: Math.max(
                                group._cacheRefreshMinMinutes,
                                Math.min(
                                    group._cacheRefreshMaxMinutes,
                                    Math.round(group._stabilityDraftCacheRefreshSecs / 60)))
                            onValueModified: {
                                var secs = value * 60
                                if (secs !== group._stabilityDraftCacheRefreshSecs) {
                                    group._stabilityDraftCacheRefreshSecs = secs
                                    group._markStabilityDirty()
                                }
                            }
                        }
                        Label {
                            text: root.tr(
                                "settings.diagnostics.cache-refresh.unit", "min")
                            color: root.mutedTextColor
                            font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.leftMargin: root.uiTheme.spacingLg
                        text: root.tr(
                            "settings.diagnostics.cache-refresh.help",
                            "How often a routed site's IP addresses are refreshed (1 min – 24 h). Site IPs rarely change, so a longer interval means less network activity; the last known address is always kept and used for routing and leak-protection until a fresh one is obtained, so lengthening this never weakens blocking.")
                        color: root.mutedTextColor
                        wrapMode: Text.WordWrap
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    }
                }

                ConnTraceSwitches {
                    root: group.root
                    Layout.fillWidth: true
                    Layout.topMargin: group.root.uiTheme.spacingSm
                    guiChecked: group._stabilityDraftConnTraceGui
                    logParkedChange: group._connTraceParkedChange
                    onGuiEdited: function(value) { group._editConnTraceGuiDraft(value) }
                    onLogChangeRequested: function(change) { group._requestConnTraceLog(change) }
                }

                // Save error gets its own line so the Save / Reset row
                // does not overflow the panel.
                Label {
                    Layout.fillWidth: true
                    visible: group._stabilityErrorCode !== ""
                    color: root.uiTheme.colorAccent
                    wrapMode: Text.WordWrap
                    text: group._stabilitySaveErrorText()
                }

                // Autosave cadence for this panel's drafts. The panel has no
                // Save button: an edit is committed by the footer Apply, by
                // leaving the section, or automatically after this idle delay.
                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.topMargin: root.uiTheme.spacingSm
                    spacing: root.uiTheme.spacingXxs

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: root.uiTheme.spacingSm
                        Label {
                            text: root.tr(
                                "settings.autosave.label",
                                "Save changes automatically after")
                            color: root.mutedTextColor
                            font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        }
                        ThemedSpinBox {
                            id: autosaveSpin
                            property string searchTargetId: "setting.settings.autosave.label"
                            theme: root.uiTheme
                            editable: true
                            from: group._autosaveMinSecs
                            to: group._autosaveMaxSecs
                            stepSize: 5
                            value: root.uiRevision >= 0
                                ? Math.max(group._autosaveMinSecs,
                                    Math.min(group._autosaveMaxSecs,
                                        Number(root.prefs.settingsAutosaveSecs || 60)))
                                : 60
                            onValueModified: {
                                if (value !== Number(root.prefs.settingsAutosaveSecs || 60)) {
                                    root.updatePrefs({ settingsAutosaveSecs: value })
                                    root.emitPrefs()
                                }
                            }
                            Accessible.name: root.tr(
                                "settings.autosave.label",
                                "Save changes automatically after")
                        }
                        Label {
                            text: root.tr("settings.autosave.unit", "s")
                            color: root.mutedTextColor
                            font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.leftMargin: root.uiTheme.spacingLg
                        text: root.tr(
                            "settings.autosave.help",
                            "Changes on this page are saved automatically once you stop editing, when you press Apply, and when you leave the page. Reset restores the factory defaults.")
                        color: root.mutedTextColor
                        wrapMode: Text.WordWrap
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.topMargin: root.uiTheme.spacingXs
                    spacing: root.uiTheme.spacingSm

                    ThemedButton {
                        property string searchTargetId: "action.stability-reset"
                        theme: root.uiTheme
                        text: root.tr(
                            "settings.diagnostics.service-stability.reset", "Reset")
                        ToolTip.visible: hovered
                        ToolTip.delay: 400
                        ToolTip.text: root.tr(
                            "settings.diagnostics.service-stability.reset-tooltip",
                            "Reset to factory defaults (recoverable, 20 restarts, 100 ms, 5 s)")
                        enabled: !group._stabilityLoading
                            && (group._stabilityDraftIsCritical
                                || group._stabilityDraftMaxRestarts !== 20
                                || group._stabilityDraftBackoffBaseMs !== 100
                                || group._stabilityDraftBackoffCapSec !== 5
                                || group._stabilityDraftConnTraceGui)
                        onClicked: group._resetStabilityToDefaults()
                    }
                    Item { Layout.fillWidth: true }
                    Label {
                        visible: group._stabilityDirty && !group._stabilityLoading
                        color: root.mutedTextColor
                        text: root.tr(
                            "settings.autosave.pending", "Unsaved — saving shortly")
                    }
                    Label {
                        visible: group._stabilityJustSaved
                            && group._stabilityErrorCode === ""
                            && !group._stabilityDirty
                        color: root.uiTheme.colorAccent
                        text: root.tr(
                            "settings.diagnostics.service-stability.saved", "Saved")
                    }
                }
            }
        }
    }

    QtObject {
        id: exportState
        property bool busy: false
        property bool failed: false
        property string message: group.root.tr("diag.archive.state-ready", "Ready")
        property string lastArchivePath: ""
        property string lastArchiveDir: ""
        property double lastArchiveSizeBytes: 0
        property string lastErrorCode: ""

        function start() {
            if (busy) return
            var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
            if (!group.root.bridgeAvailable
                    || bridge === null
                    || typeof bridge.rpcDiagnosticsExportArchive !== "function") {
                failed = true
                lastErrorCode = "bridge-unavailable"
                message = group.root.tr("diag.archive.bridge-unavailable",
                    "Service bridge not connected — export unavailable")
                return
            }
            busy = true
            failed = false
            lastErrorCode = ""
            message = group.root.tr("diag.archive.state-exporting", "Exporting...")
            var corr = bridge.rpcDiagnosticsExportArchive(
                true, true, true, group.root.diagnosticsArchiveRedactionLevel,
                group.root.diagnosticsArchiveSessionOnly ? group.root.appSessionDayStartMs : 0)
            group.root.rpc.registerRpcCallback(corr,
                function(ok, payload, errorCode, errorMessage) {
                    exportState.busy = false
                    if (!ok) {
                        exportState.failed = true
                        exportState.lastErrorCode = String(errorCode || "unknown")
                        var label = (typeof group.root.ipcErrorLabel === "function")
                            ? group.root.ipcErrorLabel(exportState.lastErrorCode)
                            : exportState.lastErrorCode
                        exportState.message = group.root.tr(
                            "diag.archive.state-failed",
                            "Export failed") + ": " + label
                        return
                    }
                    exportState.failed = false
                    var path = String((payload && payload["archive-path"])
                        || (payload && payload.archive_path) || "")
                    exportState.lastArchivePath = path
                    var lastSep = path.lastIndexOf("\\")
                    if (lastSep < 0) lastSep = path.lastIndexOf("/")
                    exportState.lastArchiveDir = lastSep >= 0
                        ? path.substring(0, lastSep) : ""
                    exportState.lastArchiveSizeBytes = Number(
                        (payload && payload["size-bytes"])
                        || (payload && payload.size_bytes) || 0)
                    exportState.message = group.root.tr(
                        "diag.archive.state-saved-with-size",
                        "Archive saved: {path} ({size})")
                        .replace("{path}", path)
                        .replace("{size}",
                            group.formatBytes(exportState.lastArchiveSizeBytes))
                    group.root.statusLine = exportState.message
                })
        }
    }

    Dialog {
        id: clearLogsConfirm
        x: Math.round((group.Window.width - width) / 2)
        y: Math.round((group.Window.height - height) / 2)
        width: 460
        modal: true
        title: root.tr("diag.logs.clear-confirm-title", "Clear operational logs?")
        background: Rectangle {
            radius: root.uiTheme.radiusSm
            color: root.uiTheme.colorPanel
            border.width: root.uiTheme.borderWidth
            border.color: root.uiTheme.stateDefaultBorder
        }
        header: Rectangle {
            color: root.uiTheme.colorPanel
            implicitHeight: clearLogsTitle.implicitHeight + root.uiTheme.spacingMd * 2
            Label {
                id: clearLogsTitle
                anchors.fill: parent
                anchors.margins: root.uiTheme.spacingMd
                text: clearLogsConfirm.title
                color: root.textColor
                font.bold: true
                wrapMode: Text.WordWrap
                verticalAlignment: Text.AlignVCenter
            }
        }
        ColumnLayout {
            anchors.fill: parent
            anchors.margins: root.uiTheme.spacingMd
            spacing: root.uiTheme.spacingSm
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: root.textColor
                text: root.tr("diag.logs.clear-confirm-body",
                    "This will permanently delete log files. The audit trail will not be affected.")
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: root.mutedTextColor
                text: root.tr("diag.logs.clear-dry-run-summary",
                    "Would delete {count} files ({size})")
                    .replace("{count}", String(storageHealth.logFileCount || 0))
                    .replace("{size}", group.formatBytes(storageHealth.logsSizeBytes))
            }
            RowLayout {
                Layout.fillWidth: true
                Layout.topMargin: root.uiTheme.spacingSm
                Item { Layout.fillWidth: true }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("action.apply", "Apply")
                    enabled: !group._clearing
                    onClicked: {
                        clearLogsConfirm.close()
                        group._performLogsClear()
                    }
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("action.cancel", "Cancel")
                    onClicked: clearLogsConfirm.close()
                }
            }
        }
    }
}
