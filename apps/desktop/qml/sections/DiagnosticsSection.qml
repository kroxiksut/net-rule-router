import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import QtQuick.Window 2.15
import "../theme"
import "../components"
import "../lib/pure.js" as Pure

ScrollView {
    id: section
    property var root
    clip: true
    Layout.fillWidth: true
    Layout.fillHeight: true
    // Pin the scrollable content to the viewport width.
    // Without this the ScrollView adopts its content's *implicit* width, which a
    // wrapped Label (e.g. the conn-trace verdict note) reports as its full
    // UNWRAPPED width — producing a phantom horizontal scrollbar that reveals
    // nothing to its right. Mirrors SettingsSection.qml.
    contentWidth: availableWidth

    readonly property var diag: root.diagnosticsSnapshot || ({})
    readonly property var serviceHealth: diag.serviceHealth || ({})
    readonly property var securityStatus: diag.securityStatus || ({})
    readonly property var cacheHealth: diag.cacheHealth || ({})
    readonly property var logHealth: diag.logHealth || ({})
    readonly property var applicationRecovery: diag.applicationRecovery || ({})
    readonly property string recoveryFreshness: Pure.applicationRecoveryFreshness(
        !!diag.applicationRecovery && diag.origin === "service",
        Pure.diagnosticsSnapshotIsLive(diag),
        (root.backendStatus || {}).kind === "connected",
        root.diagnosticsSnapshotReadFailed || root._diagnosticsReadInFlight)
    readonly property bool recoveryCurrent: recoveryFreshness === "current"
    readonly property string recoveryOutcome: recoveryCurrent
        ? (applicationRecovery.outcome || "unknown") : recoveryFreshness
    readonly property bool showRecoveryDetails: recoveryCurrent && recoveryOutcome !== "stale"
    // The service could not be asked: every card is a placeholder, and a
    // placeholder's `false` is not a verdict.
    readonly property bool statusUnknown: diag.origin === "unavailable" || diag.origin === "preview"
    readonly property string noDataText: root.tr("diag.status.no-data",
        "No data from the service yet")

    function recoveryStateText(state) {
        switch (state) {
        case "in-progress": return root.tr("diag.application-recovery.in-progress", "In progress")
        case "applied": return root.tr("diag.application-recovery.applied", "Applied")
        case "incomplete": return root.tr("diag.application-recovery.incomplete", "Incomplete")
        case "stale": return root.tr("diag.application-recovery.stale", "Outdated")
        case "restored": return root.tr("diag.application-recovery.restored", "Restored")
        case "not-required": return root.tr("diag.application-recovery.not-required", "Not required")
        default: return root.tr("diag.application-recovery.unknown", "Unknown")
        }
    }

    // The mutable alert list lives on the window so the integrity banner
    // and this section read one state: an Acknowledge here must take the
    // banner down too.
    readonly property var alertItems: root.securityAlertItems

    // The service's stand-in for alerts about another user's rules: only an
    // administrator can clear those, so it is refused and gets no button.
    readonly property string otherPrincipalAlertId: "alt-other-principal"

    // Count of alerts still demanding attention (active = not yet acked).
    readonly property int unreadAlertCount: {
        var n = 0
        for (var i = 0; i < alertItems.length; i++) {
            if (alertItems[i] && alertItems[i].state === "active")
                n++
        }
        return n
    }

    // Map a backend alert-kind slug to a localized label, falling back
    // to the raw slug when no label exists (e.g. a future kind the GUI
    // doesn't know yet). The whole `diag.alert.kind.*` namespace is
    // populated in locales/{en,ru}.json.
    function _alertKindLabel(kind) {
        // Backend kind slugs are snake_case (`db_tamper_detected`), but
        // locale key segments must be kebab-case (the validator rejects
        // underscores and would drop the whole file). Convert for the
        // lookup; the fallback keeps the raw slug for display.
        var slug = String(kind || "").replace(/_/g, "-")
        return root.tr("diag.alert.kind." + slug, String(kind || ""))
    }

    // Optional longer explanation for a kind, shown under the kind
    // label. Empty when the kind has no `diag.alert.kind-detail.*`
    // entry — most kinds don't need one, the short label suffices.
    function _alertDetailText(kind) {
        var slug = String(kind || "").replace(/_/g, "-")
        return root.tr("diag.alert.kind-detail." + slug, "")
    }

    // Tamper and key-reset alerts trust rule sets when acknowledged, so the
    // rows the service's dry-run lists are shown first and sent back.
    function _adoptsRows(kind) {
        return kind === "db_tamper_detected" || kind === "key_reset_with_existing_data"
    }

    // Two-phase MutationSubmit acknowledge: the dry-run mints a
    // confirmation token, the confirm executes the ack.
    function _acknowledgeAlert(alertId, kind) {
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcMutationSubmit !== "function") {
            root.statusLine = root.tr("diag.alert.ack-unavailable",
                "Cannot acknowledge: service connection unavailable.")
            return
        }
        var payload = { "alert-id": String(alertId) }
        var corr = nrrNativeBridge.rpcMutationSubmit("security-alert-ack", payload, true, "")
        root.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
            if (!ok) {
                section._announceAlertAckFailed(code)
                return
            }
            if (section._adoptsRows(kind)) {
                alertAckDialog.alertId = String(alertId)
                alertAckDialog.alertKind = String(kind)
                alertAckDialog.rows = (p && p["unverified-rows"]) || []
                alertAckDialog.open()
                return
            }
            section._confirmAlertAck(alertId, payload,
                String((p && p["confirmation-token"]) || ""))
        })
    }

    // The listed rows go back unchanged; the service trusts only those whose
    // content still matches. The token is minted for this exact payload.
    function _acknowledgeShownRows(alertId, rows) {
        var refs = []
        for (var i = 0; i < rows.length; i++) {
            var r = rows[i]
            refs.push({
                "row-kind": r["row-kind"],
                "principal": r["principal"],
                "revision-id": r["revision-id"],
                "content-hash": r["content-hash"]
            })
        }
        var payload = { "alert-id": String(alertId), "adopt-rows": refs }
        var corr = nrrNativeBridge.rpcMutationSubmit("security-alert-ack", payload, true, "")
        root.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
            if (!ok) {
                section._announceAlertAckFailed(code)
                return
            }
            section._confirmAlertAck(alertId, payload,
                String((p && p["confirmation-token"]) || ""))
        })
    }

    function _closeVerifiedRollback(alertId) {
        if (!root.bridgeAvailable)
            return
        var kind = "security-alert-resolve"
        var payload = { "alert-id": String(alertId), "verify-rollback-fingerprint": true }
        var request = nrrNativeBridge.rpcMutationSubmit(kind, payload, true, "")
        root.rpc.registerRpcCallback(request, function(ok, preview, error) {
            if (!ok || !preview || preview["rollback-fingerprint-verified"] !== true
                    || !preview["confirmation-token"]) {
                root.statusLine = !ok && error !== "precondition-failed" && error !== "precondition_failed"
                    ? root.ipcErrorLabel(error) : root.tr("errors.rollback-close-unverified", "Cannot verify the rules accepted at acknowledgement. The alert remains open.")
                return
            }
            var commit = nrrNativeBridge.rpcMutationSubmit(kind, payload, false, preview["confirmation-token"])
            root.rpc.registerRpcCallback(commit, function(accepted, operation, code) {
                if (!accepted) {
                    root.statusLine = root.ipcErrorLabel(code)
                    return
                }
                root.rpc.readMutationOutcome(operation, function(done) { done("confirmation-result-unknown") }, function(failure) {
                    root.statusLine = failure ? root.ipcErrorLabel(failure)
                        : root.tr("diag.alert.closed-verified", "Rules matched. Alert closed.")
                    root.refreshDiagnosticsSnapshot()
                })
            })
        })
    }

    readonly property bool _auditChainBroken: !statusUnknown && securityStatus.auditChainOk === false
    readonly property bool _auditChainUnknown: statusUnknown

    function _confirmAlertAck(alertId, payload, token) {
        var corr2 = nrrNativeBridge.rpcMutationSubmit("security-alert-ack", payload, false, token)
        root.rpc.registerRpcCallback(corr2, function(ok2, p2, code2, msg2) {
            if (!ok2) {
                section._announceAlertAckFailed(code2)
                return
            }
            // The confirm only accepts the acknowledgement; its verdict is on
            // the operation record. On success the list and cards already come
            // from the read that settled it, alerts it raised included.
            var read = { fresh: false }
            root.rpc.readMutationOutcome(p2, section._alertAckSettledByState(alertId, read),
                function(failure) {
                    if (failure !== "") {
                        section._announceAlertAckFailed(failure, read.fresh)
                        return
                    }
                    root.statusLine = root.tr("diag.alert.ack-completed",
                        "Security alert acknowledged.")
                })
        })
    }

    // A refusal usually means the list on screen is stale (the alert was
    // already handled elsewhere, or replaced) — unless it was just re-read.
    function _announceAlertAckFailed(code, snapshotFresh) {
        root.statusLine = root.tr("diag.alert.ack-failed",
            "Failed to acknowledge alert: ") + root.ipcErrorLabel(code)
        if (snapshotFresh !== true)
            root.refreshDiagnosticsSnapshot()
    }

    // Acknowledged exactly when the service no longer lists the alert as
    // active. Judged on the window's own forced re-read, so the verdict and
    // what the page shows come from one answer; `read.fresh` records whether
    // that answer was applied.
    function _alertAckSettledByState(alertId, read) {
        return function(done) {
            root.refreshDiagnosticsSnapshot(true, function(live, status, code) {
                read.fresh = live
                done(Pure.alertAckOutcome(status, alertId, code))
            })
        }
    }

    // Wire real service
    // health. The static `diag.serviceHealth` is mock-backed at cold
    // start ("running" forever); rpcServiceHealthGet is what reflects
    // actual runtime state. On bridge unavailable / RPC failure we
    // show "unavailable" so the user sees the truth (no service is
    // running) rather than a misleading "Service running".
    property string _realServiceState: ""
    property string _realActiveRevisionId: ""
    // The service reports it could not hand the system DNS back.
    property bool _dnsNotRestored: false
    // The service holds the last applied rules: a stored book did not read.
    property bool _rulesBookUnreadable: false

    function _refreshServiceHealth() {
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcServiceHealthGet !== "function") {
            _realServiceState = "unavailable"
            _realActiveRevisionId = ""
            _dnsNotRestored = false
            _rulesBookUnreadable = false
            return
        }
        _refreshCacheTotal()
        var corr = nrrNativeBridge.rpcServiceHealthGet()
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            if (!ok) {
                section._realServiceState = "unavailable"
                section._realActiveRevisionId = ""
                section._dnsNotRestored = false
                section._rulesBookUnreadable = false
                return
            }
            section._dnsNotRestored = Pure.systemDnsNotRestored(payload)
            section._rulesBookUnreadable = Pure.rulesBookUnreadable(payload)
            section._realServiceState = String(
                (payload && payload["service-state"])
                || (payload && payload.service_state) || "unavailable")
            section._realActiveRevisionId = String(
                (payload && payload["active-revision-id"])
                || (payload && payload.active_revision_id) || "")
        })
    }
    // Refresh only the live cache total (cheap page_size=1 fetch)
    // so the "Entries" card reflects the real service cache count without the
    // user having to open the full viewer. Updates `root.diagCacheEntriesTotal` only;
    // it never touches the on-demand `_cacheEntries` list.
    function _refreshCacheTotal() {
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcCacheEntriesList !== "function")
            return
        var corr = nrrNativeBridge.rpcCacheEntriesList("", 1)
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            if (!ok) return
            var page = (payload && payload.page) || {}
            if (page.total_count !== undefined && page.total_count !== null)
                root.diagCacheEntriesTotal = Number(page.total_count)
        })
    }
    // False "Service running" fix. Before the
    // first live `rpcServiceHealthGet` lands (`_realServiceState === ""`),
    // the cold-start `serviceHealth` snapshot is the only data we have — but
    // the mock/preview backend reports `state: "running"`, so trusting it
    // when no service is actually reachable falsely claims the service is up.
    // Only fall back to the snapshot while the IPC channel is connected
    // (proof a real service is serving the pipe); otherwise report
    // "unavailable" / empty so the card tells the truth.
    function _effectiveServiceState() {
        if (_realServiceState !== "") return _realServiceState
        if ((root.backendStatus || {}).kind === "connected")
            return (serviceHealth.state || "")
        return "unavailable"
    }
    function _effectiveActiveRevisionId() {
        if (_realServiceState !== "") return _realActiveRevisionId
        if ((root.backendStatus || {}).kind === "connected")
            return serviceHealth.activeRevisionId || ""
        return ""
    }
    // Revisions the service holds unapplied: its diagnostics answer is the one
    // source, and only a live one counts.
    function _effectivePendingChanges() {
        if (_realServiceState === "unavailable" || !Pure.diagnosticsSnapshotIsLive(diag))
            return 0
        return Number(serviceHealth.pendingChanges || 0)
    }

    /// One line about where the service's start sits relative to the boot's
    /// sign-in phase. Empty when the host has no such record — the card then
    /// says nothing rather than implying the service was measured and cleared.
    ///
    /// Seconds, one decimal: the question is "did this take part in a wait the
    /// user felt", and milliseconds pretend to a precision the answer does not
    /// need.
    function _bootTimingText() {
        var health = section.serviceHealth || {}
        var relation = String(health.startRelativeToSignIn || "unknown")
        if (relation !== "after" && relation !== "before") return ""
        var gapMs = Number(health.startSignInGapMs)
        if (!isFinite(gapMs) || gapMs < 0) return ""
        var seconds = (gapMs / 1000).toFixed(1)
        return relation === "after"
            ? root.tr("diag.service.started-after-sign-in",
                "The service started %1 s after this boot reached the sign-in screen.").arg(seconds)
            : root.tr("diag.service.started-before-sign-in",
                "The service started %1 s before this boot reached the sign-in screen.").arg(seconds)
    }

    Component.onCompleted: {
        _refreshServiceHealth()
        _consumePendingExplainHost()
        _consumePendingSiteCheck()
        _consumeAlertsFocus()
        root.refreshDiagnosticsOnPageOpen()
    }
    // A block notice deep-links the host to probe, consumed once: coming back
    // later must not re-run what the user already saw.
    onVisibleChanged: {
        if (visible) {
            section._consumePendingExplainHost()
            section._consumePendingSiteCheck()
            section._consumeAlertsFocus()
            root.refreshDiagnosticsOnPageOpen()
        }
    }
    // Asked while this page is already open. Deferred: the host is assigned
    // before its address and program, which must travel with it.
    Connections {
        target: root.notificationsController
        function onPendingExplainHostChanged() {
            if (section.visible)
                Qt.callLater(section._consumePendingExplainHost)
        }
        function onPendingSiteCheckHostChanged() {
            if (section.visible)
                Qt.callLater(section._consumePendingSiteCheck)
        }
        function onPendingSiteCheckFocusChanged() {
            if (section.visible)
                Qt.callLater(section._consumePendingSiteCheck)
        }
    }
    function serviceStateLabel(state) {
        if (state === "running") return root.tr("diag.status.service-running", "Service running")
        if (state === "degraded") return root.tr("diag.status.service-degraded", "Service degraded")
        if (state === "starting") return root.tr("diag.status.service-starting", "Service starting...")
        if (state === "recovery-required")
            return root.tr("diag.status.service-recovery-required",
                "Service requires recovery action")
        return root.tr("diag.status.service-unavailable", "Service unavailable")
    }
    function cacheStateLabel() {
        if (statusUnknown) return noDataText
        if (cacheHealth.healthy === false)
            return root.tr("diag.status.cache-stale", "Cache entries stale")
        return root.tr("diag.status.cache-healthy", "Cache healthy")
    }
    function _consumePendingExplainHost() {
        var host = String(root.notificationsController.pendingExplainHost || "").trim()
        if (host === "") return
        var nc = root.notificationsController
        var ip = nc.pendingExplainIp
        var process = nc.pendingExplainProcess
        nc.pendingExplainHost = ""
        nc.pendingExplainIp = ""
        nc.pendingExplainProcess = ""
        explainPanel.probe(host, ip, process)
        // The panel sits at the bottom of the page; bring the answer into view.
        Qt.callLater(function() {
            var flick = section.contentItem
            flick.contentY = Math.max(0,
                Math.min(explainPanel.y, flick.contentHeight - flick.height))
            explainPanel.focusInput()
        })
    }
    Connections {
        target: root
        function onSecurityAlertsFocusPendingChanged() {
            if (section.visible) Qt.callLater(section._consumeAlertsFocus)
        }
    }
    // A refused change sent the user here: the alerts in view, the first one
    // that can be acknowledged under the keyboard.
    function _consumeAlertsFocus() {
        if (!root.securityAlertsFocusPending) return
        root.securityAlertsFocusPending = false
        root.refreshDiagnosticsSnapshot()
        Qt.callLater(function() {
            var flick = section.contentItem
            flick.contentY = Math.max(0,
                Math.min(securityCard.y, flick.contentHeight - flick.height))
            for (var i = 0; i < alertRepeater.count; i++) {
                var card = alertRepeater.itemAt(i)
                if (card && card.ackButton.visible) {
                    card.ackButton.forceActiveFocus(Qt.TabFocusReason)
                    return
                }
            }
        })
    }
    function _consumePendingSiteCheck() {
        var nc = root.notificationsController
        var host = String(nc.pendingSiteCheckHost || "").trim()
        if (host === "" && !nc.pendingSiteCheckFocus) return
        var searchFocus = nc.pendingSiteCheckFocus
        nc.pendingSiteCheckHost = ""
        nc.pendingSiteCheckFocus = false
        if (host !== "") siteCheckPanel.check(host)
        Qt.callLater(function() {
            // The user can leave while the diagnostics page is still loading.
            // A stale request must not pull focus back from the current page.
            if (root.section !== "diagnostics") return
            var flick = section.contentItem
            flick.contentY = Math.max(0,
                Math.min(siteCheckPanel.y, flick.contentHeight - flick.height))
            var target = siteCheckPanel.focusInput()
            if (searchFocus && typeof root.highlightSearchTarget === "function")
                root.highlightSearchTarget(target)
        })
    }
    Connections {
        target: root.refreshAction
        function onTriggered() { section._refreshServiceHealth() }
    }
    // QML instantiates children's `Component.onCompleted` BEFORE the
    // ApplicationWindow's, which means the first `rpcServiceHealthGet`
    // call from this section can fire before Main.qml has connected
    // `nrrNativeBridge.rpcResponse` to `handleRpcResponse` — the
    // response is emitted, has no slot to deliver into, and the
    // callback in `pendingRpc` never runs. The 30 s GC eventually
    // synthesises a timeout, but the section meanwhile shows
    // "unavailable". A periodic re-poll heals the race without
    // depending on cross-Section ordering.
    Connections {
        target: root
        function onBackendStatusChanged() {
            if ((root.backendStatus || {}).kind === "connected") {
                section._refreshServiceHealth()
            }
        }
    }
    Timer {
        id: serviceHealthRepoll
        interval: 5000
        running: section.visible && Qt.application.state === Qt.ApplicationActive
        repeat: true
        onTriggered: {
            section._refreshServiceHealth()
            root.refreshDiagnosticsOnPageOpen()
        }
    }


    // Read-only cache-entries viewer. On demand, pull the
    // FQDN/IP resolution cache page-by-page via `cache.entries.list`. The
    // service applies redaction (compact tier reduces hostnames to eTLD+1
    // and masks IPs) — `_cacheEntriesRedacted` drives the privacy notice.
    // Client-side filter across all visible columns. When set, the viewer
    // auto-pages the whole cache (see _loadCacheEntries) so the filter sees
    // every entry, not just the first loaded page.
    function _cacheBridgeReady() {
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcCacheClear !== "function") {
            root.statusLine = root.tr("status.bridge-unavailable",
                "Service bridge not connected.")
            return false
        }
        return true
    }
    // The cache render pipeline is three staged bindings:
    //   1. `_cacheFlatFiltered` — the flat (hostname, ip) rows that pass the
    //      free-text search AND the source/freshness/route equality filters.
    //      Used verbatim for the TSV copy (one line per address, lossless).
    //   2. `_cacheFiltered` — the FLAT rows grouped by hostname into one display
    //      row per host, then sorted by the active column. This is what the table,
    //      the no-match state and the render cap operate over.
    // Each is a plain property binding so a change to any dependency re-runs it.
    function _formatCacheTs(ms) {
        var n = Number(ms || 0)
        if (!isFinite(n) || n <= 0) return "—"
        var d = new Date(n)
        function pad(x) { return (x < 10 ? "0" : "") + String(x) }
        return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate())
            + " " + pad(d.getHours()) + ":" + pad(d.getMinutes())
    }
    // Compact "remaining TTL" for the merged Freshness column:
    // "3 m" / "2 h" / "5 d" (localized unit) or "expired" once the entry is past
    // its expiry. The full timestamps stay available on hover (see the cell tooltip).
    function _copyToClipboard(text) {
        if (typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                && typeof nrrNativeBridge.copyToClipboard === "function") {
            nrrNativeBridge.copyToClipboard(String(text))
            root.statusLine = root.tr("status.copied-to-clipboard", "Copied to clipboard.")
        }
    }
    // Label for a per-value copy item: the verb plus the value itself, elided
    // for DISPLAY only — the clipboard always receives the full string. Without
    // the cap a long process path or a host with many addresses stretched the
    // context menu past the window edge.
    function _copyValueLabel(value) {
        var text = String((value === undefined || value === null) ? "" : value)
        if (text.length > 40) text = text.substring(0, 39) + "…"
        return root.tr("action.copy-value", "Copy: ") + text
    }
    // Every distinct address of a grouped cache row, comma-joined. The table
    // collapses them behind a "+N" expander, so a per-value copy of the address
    // column must hand back the whole set, not just the first entry.
    property bool _exportBusy: false
    property bool _exportFailed: false
    property string _exportMessage: root.tr("diag.archive.state-ready", "Ready")
    property string _exportArchivePath: ""
    property string _exportArchiveDir: ""
    property string _exportErrorCode: ""
    // Diagnostic-archive privacy tier forwarded as the 4th arg to
    // rpcDiagnosticsExportArchive: "standard" (default, redacted) or
    // "diagnostics" (extra cache/storage/decision detail, less redacted).
    // The value lives on `root` (shared with the Settings export surface) so
    // both radios present ONE choice, and is persisted through the preferences
    // store so it survives a restart. The companion
    // `root.diagnosticsArchiveSessionOnly` (default ON) trims the archive to
    // the session's calendar day by sending `root.appSessionDayStartMs` as the
    // logs cutoff, so yesterday's rotated segments stay out of a routine
    // support archive while an app/service restart mid-test keeps the whole
    // day's history. Unchecked → full history.
    // Backend must be connected for the export RPC to reach the service; mirror
    // the connectivity gate the health cards use above.
    readonly property bool _exportConnected: (root.backendStatus || {}).kind === "connected"

    function _formatBytes(value) {
        var n = Number(value || 0)
        if (!isFinite(n) || n < 0) n = 0
        if (n < 1024) return n + " B"
        if (n < 1048576) return (n / 1024).toFixed(1) + " KB"
        if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB"
        return (n / 1073741824).toFixed(2) + " GB"
    }

    function _startArchiveExport() {
        if (section._exportBusy) return
        var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
        if (!root.bridgeAvailable
                || bridge === null
                || typeof bridge.rpcDiagnosticsExportArchive !== "function") {
            section._exportFailed = true
            section._exportErrorCode = "bridge-unavailable"
            section._exportMessage = root.tr("diag.archive.bridge-unavailable",
                "Service bridge not connected — export unavailable")
            return
        }
        section._exportBusy = true
        section._exportFailed = false
        section._exportErrorCode = ""
        section._exportMessage = root.tr("diag.archive.state-exporting", "Exporting...")
        var corr = bridge.rpcDiagnosticsExportArchive(
            true, true, true, section.root.diagnosticsArchiveRedactionLevel,
            root.diagnosticsArchiveSessionOnly ? root.appSessionDayStartMs : 0)
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            section._exportBusy = false
            if (!ok) {
                section._exportFailed = true
                section._exportErrorCode = String(errorCode || "unknown")
                var label = (typeof root.ipcErrorLabel === "function")
                    ? root.ipcErrorLabel(section._exportErrorCode)
                    : section._exportErrorCode
                section._exportMessage = root.tr("diag.archive.state-failed",
                    "Export failed") + ": " + label
                return
            }
            section._exportFailed = false
            var path = String((payload && payload["archive-path"])
                || (payload && payload.archive_path) || "")
            section._exportArchivePath = path
            var lastSep = path.lastIndexOf("\\")
            if (lastSep < 0) lastSep = path.lastIndexOf("/")
            section._exportArchiveDir = lastSep >= 0 ? path.substring(0, lastSep) : ""
            var sizeBytes = Number((payload && payload["size-bytes"])
                || (payload && payload.size_bytes) || 0)
            section._exportMessage = root.tr("diag.archive.state-saved-with-size",
                "Archive saved: {path} ({size})")
                .replace("{path}", path)
                .replace("{size}", section._formatBytes(sizeBytes))
            root.statusLine = section._exportMessage
        })
    }

    ColumnLayout {
        width: section.availableWidth
        spacing: root.uiTheme.spacingMd

        Label {
            text: root.sectionTitle("diagnostics")
            color: root.textColor
            font.bold: true
        }

        // Stale-indicator
        Frame {
            Layout.fillWidth: true
            visible: diag.stale === true
            padding: root.uiTheme.spacingSm
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            RowLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm
                Label {
                    text: section.statusUnknown
                        ? section.noDataText
                        : root.tr("diag.status.stale-data-warning", "Status data may be outdated")
                    color: section.statusUnknown ? root.mutedTextColor : root.uiTheme.colorAccent
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                }
            }
        }

        // Service Health card
        Frame {
            Layout.fillWidth: true
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm - root.uiTheme.spacingXxs
                Label {
                    text: root.tr("label.service", "Service")
                    color: root.textColor
                    font.bold: true
                }
                Label {
                    readonly property string _state: section._effectiveServiceState()
                    text: serviceStateLabel(_state)
                    color: _state === "running" ? root.mutedTextColor : root.uiTheme.colorAccent
                }
                Label {
                    readonly property string _rev: section._effectiveActiveRevisionId()
                    visible: _rev !== ""
                    text: root.tr("diag.service.revision-label", "Active revision")
                        + ": " + _rev
                    color: root.mutedTextColor
                }
                Label {
                    readonly property int _pending: section._effectivePendingChanges()
                    visible: _pending > 0
                    text: root.tr("diag.service.pending-changes-label", "Pending changes")
                        + ": " + String(_pending)
                    color: root.mutedTextColor
                }
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: root.tr("diag.application-recovery.result", "Application and recovery: %1")
                        .replace("%1", section.recoveryStateText(section.recoveryOutcome))
                    color: section.recoveryOutcome === "incomplete" || section.recoveryOutcome === "stale"
                        ? root.uiTheme.colorAccent : root.textColor
                }
                Label {
                    readonly property string attempt: section.applicationRecovery.attempt || ""
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    visible: section.showRecoveryDetails && (attempt === "apply" || attempt === "restore")
                    text: attempt === "apply"
                        ? root.tr("diag.application-recovery.attempt-apply", "Current attempt: apply rules")
                        : root.tr("diag.application-recovery.attempt-restore", "Current attempt: restore network")
                    color: root.mutedTextColor
                }
                Label {
                    readonly property var outcomes: section.applicationRecovery.components || ({})
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    visible: section.showRecoveryDetails && Pure.applicationRecoveryHasComponentResult(outcomes)
                    text: root.tr("diag.application-recovery.components", "Filters: %1 · Routes: %2 · DNS: %3")
                        .replace("%1", section.recoveryStateText(outcomes.filters))
                        .replace("%2", section.recoveryStateText(outcomes.routes))
                        .replace("%3", section.recoveryStateText(outcomes.dns))
                    color: root.mutedTextColor
                }
                ThemedButton {
                    theme: root.uiTheme
                    visible: section.showRecoveryDetails
                        && section.applicationRecovery.recoveryAction === "restore-network"
                    text: root.tr("settings.service.recovery.action", "Restore network")
                    onClicked: root.focusSetting("restore-network", {})
                }
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    visible: section._dnsNotRestored
                    text: root.tr("diag.service.dns-not-restored",
                        "System DNS could not be restored. Use Settings -> Service management -> Restore network.")
                    color: root.uiTheme.colorDanger
                }
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    visible: section._rulesBookUnreadable
                    text: root.tr("diag.service.rules-book-unreadable",
                        "The service could not read saved rules. The rules applied last stay in force until it can.")
                    color: root.uiTheme.colorAccent
                }
                // "Did this slow my start-up" is what a background service gets
                // blamed for, so the card answers with the measurement rather
                // than with a claim. Hidden when the host cannot tell — an
                // unanswerable question must not read as an exoneration.
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    visible: section._bootTimingText() !== ""
                    text: section._bootTimingText()
                    color: root.mutedTextColor
                }
            }
        }

        // What this computer cannot do (or a foreign setup blocks): the service
        // names it, the texts live in the locale files per slug.
        Frame {
            id: missingCapabilitiesCard
            readonly property var slugs: diag.missingCapabilities || []
            Layout.fillWidth: true
            visible: slugs.length > 0
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            Accessible.role: Accessible.Grouping
            Accessible.name: root.tr("platform.missing.heading", "Not available on this computer")
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm - root.uiTheme.spacingXxs
                Label {
                    text: root.tr("platform.missing.heading", "Not available on this computer")
                    color: root.textColor
                    font.bold: true
                }
                Repeater {
                    model: missingCapabilitiesCard.slugs
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: root.uiTheme.spacingXxs
                        Label {
                            Layout.fillWidth: true
                            wrapMode: Text.WordWrap
                            text: root.tr("platform.missing." + modelData + ".title", modelData)
                            color: root.textColor
                        }
                        Label {
                            Layout.fillWidth: true
                            wrapMode: Text.WordWrap
                            text: root.tr("platform.missing." + modelData + ".effect", "")
                            color: root.mutedTextColor
                        }
                    }
                }
            }
        }

        // The provider's resolver gave unusable answers while another one
        // answered clean: the user learns it is handled, not that it broke.
        Frame {
            id: dnsTamperCard
            readonly property int hosts: Number((diag.dnsTamper || {}).affectedHosts || 0)
            readonly property var names: (diag.dnsTamper || {}).examples || []
            Layout.fillWidth: true
            visible: hosts > 0
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            Accessible.role: Accessible.Grouping
            Accessible.name: root.tr("diag.dns-tamper.heading", "Your provider changes some DNS answers")
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingXxs
                Label {
                    text: root.tr("diag.dns-tamper.heading", "Your provider changes some DNS answers")
                    color: root.textColor
                    font.bold: true
                }
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: root.tr("diag.dns-tamper.body",
                        "For {count} sites the provider's name lookup gave an unusable answer. NetRuleRouter asked another resolver and routes those sites correctly anyway.")
                        .replace("{count}", String(dnsTamperCard.hosts))
                    color: root.mutedTextColor
                }
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    visible: dnsTamperCard.names.length > 0
                    text: root.tr("diag.dns-tamper.examples", "For example: {names}")
                        .replace("{names}", dnsTamperCard.names.join(", "))
                    color: root.mutedTextColor
                }
            }
        }

        // C2b: Diagnostic archive export — duplicate of the affordance in
        // Settings → «Диагностика и логи». Same RPC + locale keys (see the
        // `_startArchiveExport` helper above). Placed here, right under the
        // service status, so it is discoverable near the top of the section.
        Frame {
            Layout.fillWidth: true
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm - root.uiTheme.spacingXxs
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
                // (shared with the Settings export surface) and forwarded as the
                // 4th arg to rpcDiagnosticsExportArchive. The Binding elements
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
                        onClicked: section.root.setDiagnosticsArchiveRedactionLevel("standard")
                        Binding {
                            target: archiveLevelStandardRadio
                            property: "checked"
                            value: section.root.diagnosticsArchiveRedactionLevel === "standard"
                        }
                    }
                    ThemedRadioButton {
                        theme: root.uiTheme
                        id: archiveLevelDiagnosticsRadio
                        text: root.tr("diag.archive.level.diagnostics", "Full diagnostics")
                        ButtonGroup.group: archiveLevelGroup
                        onClicked: section.root.setDiagnosticsArchiveRedactionLevel("diagnostics")
                        Binding {
                            target: archiveLevelDiagnosticsRadio
                            property: "checked"
                            value: section.root.diagnosticsArchiveRedactionLevel === "diagnostics"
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
                // Session-only log scope (default ON);
                // twin of the checkbox in DiagnosticsLogsSettings. A plain
                // `checked` binding would be destroyed by the first click, so a
                // change on the twin surface would stop being reflected here; a
                // Binding element keeps re-asserting from the shared value.
                CheckBox {
                    id: diagArchiveSessionOnlyBox
                    Layout.fillWidth: true
                    Binding {
                        target: diagArchiveSessionOnlyBox
                        property: "checked"
                        value: section.root.diagnosticsArchiveSessionOnly
                    }
                    onToggled: section.root.setDiagnosticsArchiveSessionOnly(checked)
                    text: root.tr("diag.archive.session-only",
                        "Only logs from the current session")
                    contentItem: Text {
                        text: diagArchiveSessionOnlyBox.text
                        leftPadding: diagArchiveSessionOnlyBox.indicator.width
                            + diagArchiveSessionOnlyBox.spacing
                        verticalAlignment: Text.AlignVCenter
                        wrapMode: Text.WordWrap
                        color: root.textColor
                    }
                    Accessible.role: Accessible.CheckBox
                    Accessible.name: text
                }
                // Cap on the raw service log files attached to the archive.
                // Unlimited by default: a truncated attachment silently drops
                // the very lines a support hand-off is built to carry, so the
                // trade-off (archive size) is the user's to make explicitly.
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    Label {
                        text: root.tr("diag.archive.log-budget.label",
                            "Log size limit in the archive")
                        color: root.textColor
                        wrapMode: Text.WordWrap
                    }
                    ThemedComboBox {
                        id: archiveLogBudgetCombo
                        theme: root.uiTheme
                        implicitWidth: 200
                        model: [0, 24, 64, 128]
                        function budgetLabel(mib) {
                            if (Number(mib) === 0)
                                return root.tr("diag.archive.log-budget.unlimited",
                                    "Unlimited")
                            return Number(mib) + " MiB"
                        }
                        labelResolver: function(item) {
                            return archiveLogBudgetCombo.budgetLabel(item)
                        }
                        currentIndex: Math.max(0,
                            [0, 24, 64, 128].indexOf(section.root.archiveLogBudgetMib))
                        Component.onCompleted: archiveLogBudgetCombo.displayText =
                            archiveLogBudgetCombo.budgetLabel(
                                archiveLogBudgetCombo.model[archiveLogBudgetCombo.currentIndex])
                        popup.width: root.comboPopupWidth(archiveLogBudgetCombo, model, "",
                            function(item) { return archiveLogBudgetCombo.budgetLabel(item) })
                        onActivated: {
                            section.root.setArchiveLogBudgetMib(model[currentIndex])
                            archiveLogBudgetCombo.displayText =
                                archiveLogBudgetCombo.budgetLabel(model[currentIndex])
                        }
                        Connections {
                            target: root
                            function onUiRevisionChanged() {
                                if (!archiveLogBudgetCombo) return
                                archiveLogBudgetCombo.currentIndex = Math.max(0,
                                    [0, 24, 64, 128].indexOf(section.root.archiveLogBudgetMib))
                                archiveLogBudgetCombo.displayText =
                                    archiveLogBudgetCombo.budgetLabel(
                                        archiveLogBudgetCombo.model[
                                            archiveLogBudgetCombo.currentIndex])
                            }
                        }
                        Accessible.role: Accessible.ComboBox
                        Accessible.name: root.tr("diag.archive.log-budget.label",
                            "Log size limit in the archive")
                    }
                    Item { Layout.fillWidth: true }
                }
                ThemedTextField {
                    accessibleLabel: root.tr("diag.archive.path-label", "Last exported archive")
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    // Read-only but enabled so the path stays selectable/copyable.
                    readOnly: true
                    placeholderText: root.tr("diag.archive.path-placeholder",
                        "No archive exported yet")
                    text: section._exportArchivePath
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    ThemedButton {
                        theme: root.uiTheme
                        enabled: !section._exportBusy && section._exportConnected
                        text: root.tr("diag.logs.export-button", "Export diagnostic archive")
                        icon.source: root.uiIconSource("export")
                        onClicked: section._startArchiveExport()
                        ToolTip.visible: hovered
                        ToolTip.text: section._exportConnected
                            ? root.tr("diag.archive.service-owned-note",
                                "The archive is saved in the service archives directory (per-user).")
                            : root.tr("diag.archive.bridge-unavailable",
                                "Service bridge not connected — export unavailable")
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        enabled: section._exportArchiveDir !== ""
                        text: root.tr("action.open-folder", "Open folder")
                        onClicked: {
                            if (section._exportArchiveDir === "") return
                            root.openOwnFolder(Pure.localFolderUrl(section._exportArchiveDir))
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        // When disconnected the export button is disabled (and
                        // hover tooltips don't fire on a disabled control), so
                        // surface the reason here as the visible fallback.
                        text: section._exportConnected
                            ? section._exportMessage
                            : root.tr("diag.archive.bridge-unavailable",
                                "Service bridge not connected — export unavailable")
                        color: (section._exportFailed || !section._exportConnected)
                            ? root.uiTheme.colorAccent : root.mutedTextColor
                        wrapMode: Text.WordWrap
                    }
                }
                ProgressBar {
                    Layout.fillWidth: true
                    visible: section._exportBusy
                    indeterminate: true
                }
            }
        }

        // Security Status card
        Frame {
            id: securityCard
            Layout.fillWidth: true
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm - root.uiTheme.spacingXxs
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    Image {
                        Layout.preferredWidth: 20
                        Layout.preferredHeight: 20
                        source: root.uiIconSource("icon_audit_trail")
                        sourceSize.width: 20
                        sourceSize.height: 20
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
                        text: section._auditChainBroken
                            ? root.tr("diag.status.audit-chain-mismatch", "Audit chain mismatch detected")
                            : section._auditChainUnknown
                                ? section.noDataText
                                : root.tr("diag.status.audit-chain-ok", "Audit chain intact")
                        color: section._auditChainBroken ? root.uiTheme.colorAccent : root.mutedTextColor
                    }
                    ThemedButton {
                        property string searchTargetId: "action.audit-restart"
                        theme: root.uiTheme
                        visible: section._auditChainBroken && root.supports("auditChainRestart")
                        text: root.tr("diag.audit.restart.open", "Restart audit chain…")
                        Accessible.name: text
                        onClicked: auditChainRestartDialog.start()
                    }
                    HelpButton {
                        theme: root.uiTheme
                        visible: section._auditChainBroken && root.supports("auditChainRestart")
                        helpText: root.tr("diag.audit.restart.help",
                            "The audit journal is a tamper-evident record of every privileged change. If a record was altered or lost, the check keeps reporting it until an administrator acknowledges it. Restarting records that acknowledgement in the journal itself and continues checking from that point: the old break stays visible in the history, and any new break is reported again.")
                        accessibleLabel: root.tr("label.help", "Help")
                    }
                }

                // Prominent "N need attention" plashka
                // so a tamper / key-reset alert is hard to miss.
                Label {
                    Layout.fillWidth: true
                    visible: section.unreadAlertCount > 0
                    text: root.tr("diag.alert.unread-prefix", "Security alerts requiring attention:")
                        + " " + String(section.unreadAlertCount)
                    color: root.uiTheme.colorAccent
                    font.bold: true
                    wrapMode: Text.WordWrap
                }

                // Shown whatever the list holds: what is listed may be out of date.
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    visible: root.securityAlertsUnreadable
                    text: root.tr("diag.alert.unreadable",
                        "The service could not read its security alerts, so this list may be incomplete or out of date.")
                    color: root.uiTheme.colorWarning
                    wrapMode: Text.WordWrap
                }

                Label {
                    Layout.fillWidth: true
                    visible: section.alertItems.length === 0 && !root.securityAlertsUnreadable
                    text: root.securityAlertsKnown
                        ? root.tr("diag.alert.no-active-alerts", "No active alerts")
                        : section.noDataText
                    color: root.mutedTextColor
                }

                Repeater {
                    id: alertRepeater
                    model: section.alertItems
                    delegate: Frame {
                        property alias ackButton: ackButton
                        Layout.fillWidth: true
                        padding: root.uiTheme.spacingSm - root.uiTheme.spacingXxs
                        background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
                        ColumnLayout {
                            anchors.fill: parent
                            spacing: root.uiTheme.spacingXxs
                            RowLayout {
                                Layout.fillWidth: true
                                Label {
                                    Layout.fillWidth: true
                                    text: modelData.state === "active"
                                        ? root.tr("diag.alert.title-active", "Active security alert")
                                        : root.tr("diag.alert.title-acknowledged", "Acknowledged alert")
                                    color: modelData.requiresAction ? root.uiTheme.colorAccent : root.textColor
                                    font.bold: true
                                    wrapMode: Text.WordWrap
                                }
                                ThemedButton {
                                    id: ackButton
                                    theme: root.uiTheme
                                    visible: modelData.state === "active"
                                        && modelData.alertId !== section.otherPrincipalAlertId
                                    text: root.tr("diag.alert.action-acknowledge", "Acknowledge")
                                    onClicked: section._acknowledgeAlert(modelData.alertId, modelData.kind)
                                }
                                ThemedButton {
                                    theme: root.uiTheme
                                    visible: modelData.state === "acknowledged" && modelData.kind === "rules_store_rolled_back"
                                        && modelData.alertId !== section.otherPrincipalAlertId
                                    text: root.tr("diag.alert.close-verified", "Verify rules and close alert")
                                    onClicked: section._closeVerifiedRollback(modelData.alertId)
                                }
                            }
                            Label {
                                Layout.fillWidth: true
                                text: section._alertKindLabel(modelData.kind) + " · " + modelData.reasonCode
                                color: root.mutedTextColor
                                wrapMode: Text.WordWrap
                            }
                            Label {
                                Layout.fillWidth: true
                                visible: text.length > 0
                                text: section._alertDetailText(modelData.kind)
                                color: root.textColor
                                wrapMode: Text.WordWrap
                            }
                            Label {
                                Layout.fillWidth: true
                                text: modelData.raisedFile
                                color: root.mutedTextColor
                                font.pixelSize: Math.max(11, root.uiTheme.baseFontSizePx - 1)
                                wrapMode: Text.WrapAnywhere
                            }
                        }
                    }
                }
            }
        }

        // Cache Health card
        Frame {
            Layout.fillWidth: true
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm - root.uiTheme.spacingXxs
                Label {
                    text: root.tr("diag.cache.title", "Cache")
                    color: root.textColor
                    font.bold: true
                }
                Label {
                    text: cacheStateLabel()
                    color: !section.statusUnknown && cacheHealth.healthy === false
                        ? root.uiTheme.colorAccent
                        : root.mutedTextColor
                }
                Label {
                    Layout.fillWidth: true
                    // Prefer the live service total. Fall back to the
                    // cold-start health snapshot ONLY while the IPC channel
                    // is connected (proof a real service served it) —
                    // otherwise the snapshot is the mock backend's fixed
                    // placeholder (24), so a stopped service shows "—"
                    // Instead of inventing a count. All three
                    // reads are inline so the binding stays reactive.
                    text: root.tr("diag.cache.entry-count", "Entries") + ": "
                        + (root.diagCacheEntriesTotal >= 0
                            ? String(root.diagCacheEntriesTotal)
                            : ((root.backendStatus || {}).kind === "connected"
                                ? String(cacheHealth.entryCount || 0)
                                : "—"))
                    color: root.mutedTextColor
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("diag.cache.open-window", "Open cache")
                    onClicked: root.requestSectionChange("cache")
                }
            }
        }

        // The connection trace has its own section; this card links to it.
        Frame {
            Layout.fillWidth: true
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            RowLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingXxs
                    Label {
                        text: root.tr("diag.conn-trace.title", "Connection trace")
                        color: root.textColor
                        font.bold: true
                    }
                    Label {
                        Layout.fillWidth: true
                        text: root.tr("diag.conn-trace.card-summary",
                            "Which interface each outgoing connection actually left through.")
                        color: root.mutedTextColor
                        wrapMode: Text.WordWrap
                    }
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("diag.conn-trace.open-window", "Open connection trace")
                    onClicked: root.requestSectionChange("conn-trace")
                }
            }
        }

        // Log Health mini-card with link to Logs section
        Frame {
            Layout.fillWidth: true
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm - root.uiTheme.spacingXxs
                Label {
                    text: root.tr("diag.logs.title", "Operational logs")
                    color: root.textColor
                    font.bold: true
                }
                Label {
                    text: root.tr("diag.storage-health.log-files", "{count} log file(s)")
                        .replace("{count}", String(logHealth.fileCount || 0))
                    color: root.mutedTextColor
                }
                Label {
                    visible: Number(logHealth.droppedCount || 0) > 0
                    text: root.tr("diag.storage-health.dropped-events", "{count} event(s) dropped")
                        .replace("{count}", String(logHealth.droppedCount || 0))
                    color: root.uiTheme.colorAccent
                }
                Label {
                    visible: !section.statusUnknown && logHealth.dirWritable === false
                    text: root.tr("diag.storage-health.dir-not-writable", "Log directory is not writable")
                    color: root.uiTheme.colorAccent
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.sectionTitle("logs")
                    onClicked: root.section = "logs"
                }
            }
        }

        // Which rule would win for a destination. Block notices and the
        // connection trace land here with the destination already filled in.
        RuleDiagnosticsPanel {
            id: explainPanel
            root: section.root
        }

        // "Is it us or the site?" The trace and the site notices land here
        // with the site already filled in.
        SiteCheckPanel {
            id: siteCheckPanel
            root: section.root
        }

        SecurityAlertAckDialog {
            id: alertAckDialog
            property string alertId: ""
            ownerRoot: section.root
            onConfirmed: section._acknowledgeShownRows(alertId, rows)
        }

        AuditChainRestartDialog {
            id: auditChainRestartDialog
            ownerRoot: section.root
            // The chain verdict on the card is the snapshot's; a restart changes it.
            onClosed: section.root.refreshDiagnosticsSnapshot()
        }

        Item { Layout.fillHeight: true }
    }
}
