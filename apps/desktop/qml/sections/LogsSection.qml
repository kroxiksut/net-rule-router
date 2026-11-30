import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../theme"
import "../components"
import "../lib/pure.js" as Pure

ColumnLayout {
    id: section
    property var root
    spacing: root.uiTheme.spacingMd

    readonly property var logsCtx: root.context.logs || ({})
    readonly property var auditCtx: root.context.audit || ({})

    // Accumulating pagination model.
    //
    // First page is seeded from the cold-start snapshot
    // (`context.logs.entries` / `context.audit.entries`); subsequent
    // pages are appended through `rpcLogsList` / `rpcAuditList` and
    // resolved by `next_cursor` (snake_case on the wire; the converter
    // helpers normalise to camelCase to keep the delegate code working
    // against a single shape).
    //
    // Manual Refresh resets the accumulator to a fresh first page via
    // RPC (cursor=""); changing filters re-runs the same path.
    //
    // The operational filters are applied by the service: hiding rows here
    // left pages of nothing with the matches further back.
    property var _logEntries: []
    property var _auditEntries: []
    property string _logsCursor: ""
    property string _auditCursor: ""
    property bool _logsLoading: false
    property bool _auditLoading: false
    property string _logsError: ""
    property string _auditError: ""
    // The filter the listed rows were fetched with, so "Load more" continues
    // that listing; a newer request makes an older answer stale.
    property var _logsQuery: ({})
    property int _logsGeneration: 0
    property bool _seeded: false
    // Wall clock for the verbose-logging banner below; ticks only while shown.
    property real _verboseNowMs: Date.now()

    property string activeTab: "operational"
    // Opt-in read-only security-audit viewer ("Show security audit tab" in
    // Settings -> Diagnostics and logs, default off). The audit trail itself is
    // recorded regardless; this only gates the tab. Kept as one shared property
    // so the tab button and the bar's current index cannot disagree.
    readonly property bool auditTabAvailable: root.uiRevision >= 0 ? !!root.prefs.showAuditTab : false
    property string filterLevel: "all"
    property string filterCategory: ""
    property string filterKind: ""
    // Default the operational view to the current app session so entries from
    // previous sessions (yesterday's rotated NDJSON files) don't clutter the
    // list. "all" widens back to the full history. Deliberately NOT the same
    // cutoff as the archive "session only" export: the view filters at
    // `root.appSessionStartMs` (this GUI launch), while the archive anchors to
    // `root.appSessionDayStartMs` (local midnight) so a mid-test restart
    // cannot drop the day's earlier rotated segments from a support bundle.
    property string logRange: "current-session"

    // Click-to-sort for both log tables (mirrors the rules
    // table). DEFAULT is newest-first: operational by time descending, audit
    // by seq descending (seq is monotonic, so that's also newest-first).
    // Clicking a header column sorts by it; clicking the active column flips
    // direction. Sorting runs over a derived VIEW (`_logEntriesView` /
    // `_auditEntriesView`) so the raw `_logEntries` / `_auditEntries`
    // accumulators that drive cursor pagination stay in arrival order.
    property string logSortBy: "by-time"
    property string logSortDir: "desc"
    property string auditSortBy: "by-seq"
    property string auditSortDir: "desc"

    function _cmpLog(a, b, by) {
        if (by === "by-level")    return String(a.level || "").localeCompare(String(b.level || ""))
        if (by === "by-category") return String(a.category || "").localeCompare(String(b.category || ""))
        if (by === "by-kind")     return String(a.kind || "").localeCompare(String(b.kind || ""))
        var d = Number(a.createdAt || 0) - Number(b.createdAt || 0)   // by-time
        return d < 0 ? -1 : (d > 0 ? 1 : 0)
    }
    function _cmpAudit(a, b, by) {
        if (by === "by-kind")     return String(a.kind || "").localeCompare(String(b.kind || ""))
        if (by === "by-result")   return String(a.result || "").localeCompare(String(b.result || ""))
        if (by === "by-reason")   return String(a.reasonCode || "").localeCompare(String(b.reasonCode || ""))
        if (by === "by-revision") return String(a.revisionId || "").localeCompare(String(b.revisionId || ""))
        if (by === "by-time")     { var dt = Number(a.createdAt || 0) - Number(b.createdAt || 0); return dt < 0 ? -1 : (dt > 0 ? 1 : 0) }
        var ds = Number(a.seq || 0) - Number(b.seq || 0)              // by-seq
        return ds < 0 ? -1 : (ds > 0 ? 1 : 0)
    }
    // Derived sorted views. The binding reads logSortBy/logSortDir/_logEntries
    // (and the audit trio), so it auto-recomputes when data OR sort changes.
    readonly property var _logEntriesView: {
        var by = section.logSortBy, dir = section.logSortDir
        var copy = (section._logEntries || []).slice()
        copy.sort(function(a, b) { var c = section._cmpLog(a, b, by); return dir === "desc" ? -c : c })
        return copy
    }
    readonly property var _auditEntriesView: {
        var by = section.auditSortBy, dir = section.auditSortDir
        var copy = (section._auditEntries || []).slice()
        copy.sort(function(a, b) { var c = section._cmpAudit(a, b, by); return dir === "desc" ? -c : c })
        return copy
    }
    function setLogSort(col) {
        if (section.logSortBy === col) {
            section.logSortDir = (section.logSortDir === "asc") ? "desc" : "asc"
        } else {
            section.logSortBy = col
            section.logSortDir = (col === "by-time") ? "desc" : "asc"
        }
    }
    function logSortArrow(col) {
        if (section.logSortBy !== col) return ""
        return section.logSortDir === "asc" ? " ▲" : " ▼"
    }
    function setAuditSort(col) {
        if (section.auditSortBy === col) {
            section.auditSortDir = (section.auditSortDir === "asc") ? "desc" : "asc"
        } else {
            section.auditSortBy = col
            section.auditSortDir = (col === "by-time" || col === "by-seq") ? "desc" : "asc"
        }
    }
    function auditSortArrow(col) {
        if (section.auditSortBy !== col) return ""
        return section.auditSortDir === "asc" ? " ▲" : " ▼"
    }

    function _logEntryFromWire(w) {
        if (!w) return {}
        return {
            eventId: String(w.event_id || ""),
            createdAt: Number(w.created_at || 0),
            level: String(w.level || ""),
            category: String(w.category || ""),
            kind: String(w.kind || ""),
            messageKey: String(w.message_key || ""),
            message: String(w.message || ""),
            hasPayload: !!w.has_payload,
            correlationSummary: w.correlation_summary || [],
            args: w.args || {}
        }
    }
    function _auditEntryFromWire(w) {
        if (!w) return {}
        return {
            eventId: String(w.event_id || ""),
            seq: Number(w.seq || 0),
            kind: String(w.kind || ""),
            createdAt: Number(w.created_at || 0),
            result: String(w.result || ""),
            reasonCode: String(w.reason_code || ""),
            revisionId: w.revision_id ? String(w.revision_id) : "",
            hasPayloadSummary: !!w.has_payload_summary,
            cause: w.cause ? String(w.cause) : ""
        }
    }
    // A cause is a service slug: shown only through its translation.
    function auditCauseText(cause) {
        var slug = String(cause || "")
        return slug === "" ? "" : root.tr("audit.cause." + slug, slug)
    }
    function _seedFromSnapshot() {
        _logEntries = (logsCtx.entries || []).slice()
        _logsCursor = String(logsCtx.nextPageToken || "")
        _auditEntries = (auditCtx.entries || []).slice()
        _auditCursor = String(auditCtx.nextPageToken || "")
        _seeded = true
    }
    function _bridgeHasPagination() {
        return root.bridgeAvailable
            && typeof nrrNativeBridge !== "undefined"
            && nrrNativeBridge !== null
            && typeof nrrNativeBridge.rpcLogsList === "function"
            && typeof nrrNativeBridge.rpcAuditList === "function"
    }
    // `LogEntryFilter` on the wire (snake_case). Empty fields are left out:
    // the service reads an empty category as one no event has.
    function _logsFilter() {
        var filter = {}
        if (section.logRange === "current-session") {
            var cutoff = Math.floor(Number(root.appSessionStartMs || 0))
            if (cutoff > 0) filter.from_ms = cutoff
        }
        if (section.filterLevel !== "all") filter.level_min = section.filterLevel
        if (section.filterCategory !== "") filter.category = section.filterCategory
        if (section.filterKind !== "") filter.kind = section.filterKind
        return filter
    }
    function _refreshLogs() {
        if (_logsLoading) return
        _requestFirstLogsPage()
    }
    // Supersedes a request in flight: a filter change must not wait behind,
    // or be overwritten by, the answer to the previous filter.
    function _requestFirstLogsPage() {
        if (!_bridgeHasPagination()) {
            _logsError = "bridge-unavailable"
            return
        }
        var query = section._logsFilter()
        var generation = ++section._logsGeneration
        _logsLoading = true
        _logsError = ""
        var corr = nrrNativeBridge.rpcLogsList(query, "", 50)
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            if (generation !== section._logsGeneration) return
            section._logsLoading = false
            if (!ok) {
                section._logsError = String(errorCode || "unknown")
                // Rows of the previous filter must not stand under the new one.
                if (JSON.stringify(query) !== JSON.stringify(section._logsQuery)) {
                    section._logEntries = []
                    section._logsCursor = ""
                    section._logsQuery = query
                }
                return
            }
            var items = (payload && payload.items) || []
            var converted = []
            for (var i = 0; i < items.length; i++) {
                converted.push(section._logEntryFromWire(items[i]))
            }
            section._logsQuery = query
            section._logEntries = converted
            section._logsCursor = String((payload && payload.next_cursor) || "")
        })
    }
    function _loadMoreLogs() {
        if (_logsLoading) return
        if (_logsCursor === "") return
        if (!_bridgeHasPagination()) {
            _logsError = "bridge-unavailable"
            return
        }
        var generation = section._logsGeneration
        _logsLoading = true
        _logsError = ""
        var corr = nrrNativeBridge.rpcLogsList(section._logsQuery, _logsCursor, 50)
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            if (generation !== section._logsGeneration) return
            section._logsLoading = false
            if (!ok) {
                section._logsError = String(errorCode || "unknown")
                return
            }
            var items = (payload && payload.items) || []
            var converted = []
            for (var i = 0; i < items.length; i++) {
                converted.push(section._logEntryFromWire(items[i]))
            }
            section._logEntries = section._logEntries.concat(converted)
            section._logsCursor = String((payload && payload.next_cursor) || "")
        })
    }
    function _refreshAudit() {
        if (_auditLoading) return
        if (!_bridgeHasPagination()) {
            _auditError = "bridge-unavailable"
            return
        }
        _auditLoading = true
        _auditError = ""
        var corr = nrrNativeBridge.rpcAuditList({}, "", 50)
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            section._auditLoading = false
            if (!ok) {
                section._auditError = String(errorCode || "unknown")
                return
            }
            var items = (payload && payload.items) || []
            var converted = []
            for (var i = 0; i < items.length; i++) {
                converted.push(section._auditEntryFromWire(items[i]))
            }
            section._auditEntries = converted
            section._auditCursor = String((payload && payload.next_cursor) || "")
        })
    }
    function _loadMoreAudit() {
        if (_auditLoading) return
        if (_auditCursor === "") return
        if (!_bridgeHasPagination()) {
            _auditError = "bridge-unavailable"
            return
        }
        _auditLoading = true
        _auditError = ""
        var corr = nrrNativeBridge.rpcAuditList({}, _auditCursor, 50)
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            section._auditLoading = false
            if (!ok) {
                section._auditError = String(errorCode || "unknown")
                return
            }
            var items = (payload && payload.items) || []
            var converted = []
            for (var i = 0; i < items.length; i++) {
                converted.push(section._auditEntryFromWire(items[i]))
            }
            section._auditEntries = section._auditEntries.concat(converted)
            section._auditCursor = String((payload && payload.next_cursor) || "")
        })
    }

    Component.onCompleted: {
        _seedFromSnapshot()
        // Opened at launch, the section is visible from birth and never sees
        // a visibility change; next tick, so the window's RPC wiring is in place.
        if (visible) Qt.callLater(_loadIfEmpty)
    }

    // The launch snapshot no longer carries the first page: fetching logs and
    // audit before the window exists cost two IPC timeouts of black screen on a
    // slow service and bought nothing, because this screen is opened, not
    // watched. Load on show instead — and only when there is nothing yet, so
    // coming back to the tab does not throw away what the user was reading.
    onVisibleChanged: if (visible) _loadIfEmpty()

    function _loadIfEmpty() {
        if (_logEntries.length === 0) _refreshLogs()
        if (_auditEntries.length === 0) _refreshAudit()
    }

    // One reload for a burst of filter edits: leaving the category box by
    // clicking the level list finishes one edit and starts another.
    Timer {
        id: logsFilterDebounce
        interval: 300
        onTriggered: section._requestFirstLogsPage()
    }
    onLogRangeChanged: logsFilterDebounce.restart()
    onFilterLevelChanged: logsFilterDebounce.restart()
    onFilterCategoryChanged: logsFilterDebounce.restart()
    onFilterKindChanged: logsFilterDebounce.restart()

    // Wide enough for the timestamp as rendered (the zone suffix included) in
    // the current font; a fixed width let the suffix run into the next column.
    readonly property real timeColumnWidth:
        Math.max(170, Math.ceil(timeSample.implicitWidth) + root.uiTheme.spacingSm)
    Label {
        id: timeSample
        visible: false
        text: section.formatCreatedAt(Date.UTC(2000, 11, 28, 20, 58, 58))
    }

    function formatCreatedAt(ms) {
        var n = Number(ms || 0)
        if (!isFinite(n) || n <= 0) return "-"
        // Render in the user's local timezone — the wire field
        // `created_at` is UTC milliseconds; toISOString would force
        // UTC and not reflect the actual wall-clock the user sees.
        var d = new Date(n)
        function pad(x) { return (x < 10 ? "0" : "") + String(x) }
        var date = d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate())
        var time = pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds())
        // Compute the local UTC offset suffix so the column is self-
        // documenting (e.g., "+03:00") and the user can correlate
        // with server-side NDJSON which is recorded in UTC ms.
        var offMin = -d.getTimezoneOffset()
        var sign = offMin >= 0 ? "+" : "-"
        var abs = Math.abs(offMin)
        var off = sign + pad(Math.floor(abs / 60)) + ":" + pad(abs % 60)
        return date + " " + time + " " + off
    }
    function formatMessage(entry) {
        // A tagged event translates by its `diag.event.*` key and fills named
        // `{field}` placeholders from its fields; the English text is the
        // fallback, then the area it came from.
        var fallback = String(entry.message || "") || String(entry.kind || "")
        var text = root.tr(String(entry.messageKey || ""), fallback)
        return Pure.formatLogLine(text, fallback, entry.args, entry.correlationSummary)
    }

    Label { text: root.sectionTitle("logs"); color: root.textColor; font.bold: true }

    // Verbose-logging state: the exact wording Settings -> Diagnostics and
    // logs shows in its closed dropdown (`root.verboseLoggingStateText`), so
    // this line and that one never drift apart. Hidden once the window is
    // over; "Open settings" is where the mode is changed or extended.
    RowLayout {
        id: verboseLoggingBanner
        Layout.fillWidth: true
        visible: root.uiRevision >= 0 ? root.verboseLoggingIsActive() : false
        spacing: root.uiTheme.spacingSm
        Label {
            id: verboseLoggingBannerLabel
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            color: root.mutedTextColor
            text: root.uiRevision >= 0 ? root.verboseLoggingStateText(section._verboseNowMs) : ""
            wrapMode: Text.WordWrap
            Accessible.role: Accessible.StaticText
            Accessible.name: text
        }
        ThemedButton {
            theme: root.uiTheme
            text: root.tr("action.open-settings", "Open settings")
            Accessible.role: Accessible.Button
            Accessible.name: text
            onClicked: root.openSettingsCategory("diagnostics")
        }
        Timer {
            interval: 20000
            repeat: true
            running: verboseLoggingBanner.visible
            triggeredOnStart: true
            onTriggered: section._verboseNowMs = Date.now()
        }
    }

    // D1: TabBar
    TabBar {
        id: logsTabBar
        Layout.fillWidth: true
        // Index 1 exists only while the audit tab is available; without the
        // guard the bar would select a collapsed, invisible button.
        currentIndex: section.auditTabAvailable && section.activeTab === "audit" ? 1 : 0
        // BOTH buttons carry an explicit width on purpose.
        //
        // A TabBar does not lay its buttons out like a Row: it distributes the
        // bar width across every button that has NO explicit width (an explicit
        // width opts a button out of that distribution and reserves it), and it
        // positions the results through an internal horizontal ListView.
        // Giving an explicit width to the audit button ALONE was the defect:
        // the operational button stayed "distributable" and was therefore
        // stretched to the whole bar width, so the moment the audit button grew
        // from 0 to its natural width it was positioned past the right edge of
        // that ListView viewport and never became visible. Re-distribution runs
        // on item add/remove and implicit-size changes, not when a sibling's
        // explicit width changes, so nothing corrected the stale full-width
        // sibling and the tab stayed off-screen for the whole session.
        //
        // With both widths explicit there is no distribution left to fight:
        // each button occupies exactly its own width, the hidden one collapses
        // to zero (no gap in the bar), and toggling the preference resizes that
        // single button in place - its x position already follows the
        // operational button, so the tab appears immediately.
        TabButton {
            width: implicitWidth
            text: root.tr("logs.tab.operational", "Operational")
            onClicked: section.activeTab = "operational"
        }
        TabButton {
            id: auditTabButton
            visible: section.auditTabAvailable
            width: visible ? implicitWidth : 0
            text: root.tr("logs.tab.audit", "Audit")
            onClicked: section.activeTab = "audit"
        }
    }

    // When the audit viewing tab is turned off in settings, never leave the
    // Logs view stranded on the now-hidden tab — snap it back to Operational.
    Connections {
        target: root
        function onUiRevisionChanged() {
            if (!root.prefs.showAuditTab && section.activeTab === "audit")
                section.activeTab = "operational"
        }
    }

    // D2: Filter bar (only applies to operational). Every field fills and has a
    // floor: a non-filling item is pinned at its preferred width, and the sum of
    // those overran the section at 1280 px, pushing the row past its edge.
    RowLayout {
        Layout.fillWidth: true
        visible: activeTab === "operational"
        spacing: root.uiTheme.spacingSm
        Label { text: root.tr("diag.logs.filter-time-range", "Time range"); color: root.textColor }
        ThemedComboBox {
            id: rangeCombo
            accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.logs.filter-time-range", "Time range") : ""
            theme: root.uiTheme
            Layout.fillWidth: true
            Layout.minimumWidth: 110
            Layout.preferredWidth: 180
            Layout.maximumWidth: 180
            model: [ "current-session", "all" ]
            currentIndex: 0
            function rangeLabel(id) {
                if (id === "all") return root.tr("diag.logs.range-all", "All history")
                return root.tr("diag.logs.range-current-session", "Current session")
            }
            labelResolver: function(item) { return rangeCombo.rangeLabel(item) }
            displayText: rangeLabel(model[currentIndex])
            popup.width: root.comboPopupWidth(rangeCombo, rangeCombo.model, "",
                function(item) { return rangeCombo.rangeLabel(item) })
            onActivated: section.logRange = model[currentIndex]
        }
        Label { text: root.tr("diag.logs.filter-level", "Level"); color: root.textColor }
        ThemedComboBox {
            id: levelCombo
            accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.logs.filter-level", "Level") : ""
            theme: root.uiTheme
            Layout.fillWidth: true
            Layout.minimumWidth: 100
            Layout.preferredWidth: 160
            Layout.maximumWidth: 160
            model: [ "all", "info", "warn", "error" ]
            currentIndex: 0
            function levelLabel(id) {
                if (id === "all") return root.tr("diag.logs.filter-all-levels", "All levels")
                return root.tr("diag.logs.level-" + id, id)
            }
            labelResolver: function(item) { return levelCombo.levelLabel(item) }
            displayText: levelLabel(model[currentIndex])
            popup.width: root.comboPopupWidth(levelCombo, levelCombo.model, "",
                function(item) { return levelCombo.levelLabel(item) })
            onActivated: section.filterLevel = model[currentIndex]
        }
        Label { text: root.tr("diag.logs.filter-category", "Category"); color: root.textColor }
        ThemedTextField {
            accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.logs.filter-category", "Category") : ""
            theme: root.uiTheme
            Layout.fillWidth: true
            Layout.minimumWidth: 90
            Layout.preferredWidth: 160
            Layout.maximumWidth: 160
            placeholderText: root.tr("diag.logs.filter-category", "Category")
            onEditingFinished: section.filterCategory = text.trim()
        }
        Label { text: root.tr("diag.logs.filter-kind", "Event type"); color: root.textColor }
        ThemedTextField {
            accessibleLabel: root.uiRevision >= 0 ? root.tr("diag.logs.filter-kind", "Event type") : ""
            theme: root.uiTheme
            Layout.fillWidth: true
            Layout.minimumWidth: 110
            Layout.preferredWidth: 260
            placeholderText: root.tr("diag.logs.filter-kind", "Event type")
            onEditingFinished: section.filterKind = text.trim()
        }
    }

    RowLayout {
        Layout.fillWidth: true
        visible: activeTab === "operational"
        spacing: root.uiTheme.spacingSm
        Label {
            visible: section._logsError !== ""
            text: root.tr("logs.pagination.error-prefix", "Load failed")
                + ": "
                + ((typeof root.ipcErrorLabel === "function")
                    ? root.ipcErrorLabel(section._logsError) : section._logsError)
            color: root.uiTheme.colorAccent
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
        }
        Item { Layout.fillWidth: true; visible: section._logsError === "" }
        ThemedButton {
            property string searchTargetId: "action.logs-refresh"
            theme: root.uiTheme
            enabled: !section._logsLoading
            text: section._logsLoading
                ? root.tr("logs.pagination.loading", "Loading...")
                : root.tr("action.refresh", "Refresh")
            onClicked: section._refreshLogs()
        }
        ThemedButton {
            theme: root.uiTheme
            text: root.tr("diag.logs.clear-button", "Clear logs")
            icon.source: root.uiIconSource("clear")
            onClicked: clearLogsConfirm.open()
        }
        ThemedButton {
            theme: root.uiTheme
            text: root.logsFolderAction.text
            onClicked: root.logsFolderAction.trigger()
        }
    }

    // Confirmation dialog for the Clear button. Mirrors the body of
    // the equivalent dialog in DiagnosticsLogsSettings so users get the
    // same affordance regardless of where they trigger cleanup from.
    // Backed by the real `logs.clear` IPC op; the audit trail is never touched.
    property bool _clearing: false
    function _performLogsClear() {
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcLogsClear !== "function") {
            root.statusLine = root.tr("status.bridge-unavailable",
                "Service bridge not connected.")
            return
        }
        section._clearing = true
        var corr = nrrNativeBridge.rpcLogsClear(false, false)
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            section._clearing = false
            if (!ok) {
                root.statusLine = root.tr("status.logs-cleared-failed",
                    "Failed to clear logs: ") + ((typeof root.ipcErrorLabel === "function")
                        ? root.ipcErrorLabel(String(errorCode || "unknown"))
                        : String(errorCode || "unknown"))
                return
            }
            var files = Number((payload && payload["files-deleted"]) || 0)
            var bytes = Number((payload && payload["bytes-freed"]) || 0)
            root.statusLine = root.tr("status.logs-cleared",
                "Operational logs cleared: {count} file(s), {size}")
                .replace("{count}", String(files))
                .replace("{size}", Pure.formatStorageBytes(bytes))
            section._refreshLogs()
        })
    }
    Dialog {
        id: clearLogsConfirm
        modal: true
        title: root.tr("diag.logs.clear-confirm-title", "Clear operational logs?")
        x: Math.round((section.Window.width - width) / 2)
        y: Math.round((section.Window.height - height) / 2)
        width: 460
        ColumnLayout {
            spacing: root.uiTheme.spacingSm
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 400
                wrapMode: Text.WordWrap
                color: root.textColor
                text: root.tr("diag.logs.clear-confirm-body",
                    "This will permanently delete log files. The audit trail will not be affected.")
            }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                spacing: root.uiTheme.spacingSm
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("action.confirm", "Confirm")
                    enabled: !section._clearing
                    onClicked: {
                        clearLogsConfirm.close()
                        section._performLogsClear()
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

    // D5-D6: Action row for audit tab (Refresh + Open folder)
    RowLayout {
        Layout.fillWidth: true
        visible: activeTab === "audit"
        spacing: root.uiTheme.spacingSm
        ThemedButton {
            theme: root.uiTheme
            enabled: !section._auditLoading
            text: section._auditLoading
                ? root.tr("logs.pagination.loading", "Loading...")
                : root.tr("action.refresh", "Refresh")
            onClicked: section._refreshAudit()
        }
        // The audit trail is intentionally never clearable
        // (append-only, tamper-evident). A permanently-disabled "Clear logs"
        // button read as broken; an info line states the design intent instead.
        Label {
            Layout.fillWidth: true
            Layout.maximumWidth: 420
            color: root.mutedTextColor
            wrapMode: Text.WordWrap
            verticalAlignment: Text.AlignVCenter
            text: root.tr("audit.clear-disabled-tooltip",
                "The audit trail cannot be cleared by design. Use the Operational tab to clear runtime logs.")
        }
        ThemedButton {
            theme: root.uiTheme
            text: root.logsFolderAction.text
            onClicked: root.logsFolderAction.trigger()
        }
        Label {
            visible: section._auditError !== ""
            text: root.tr("logs.pagination.error-prefix", "Load failed")
                + ": "
                + ((typeof root.ipcErrorLabel === "function")
                    ? root.ipcErrorLabel(section._auditError) : section._auditError)
            color: root.uiTheme.colorAccent
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
        }
        Item { Layout.fillWidth: true; visible: section._auditError === "" }
    }

    // D3-H: Operational table header. Mirrors the column widths of
    // the delegate below so the table stays aligned; updates to one
    // side must mirror the other.
    Frame {
        Layout.fillWidth: true
        visible: activeTab === "operational"
        padding: root.uiTheme.spacingSm
        background: Rectangle {
            color: root.uiTheme.colorPanel
            border.width: root.uiTheme.borderWidth
            border.color: root.uiTheme.stateDefaultBorder
            radius: root.uiTheme.radiusSm
        }
        RowLayout {
            anchors.fill: parent
            spacing: root.uiTheme.spacingSm
            SortHeader {
                theme: root.uiTheme
                onActivated: section.setLogSort("by-time")
                Layout.preferredWidth: section.timeColumnWidth
                text: root.tr("logs.column.time", "Time") + section.logSortArrow("by-time")
                color: section.logSortBy === "by-time" ? root.uiTheme.colorAccent : root.textColor
                font.bold: true
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: section.setLogSort("by-time") }
            }
            SortHeader {
                theme: root.uiTheme
                onActivated: section.setLogSort("by-level")
                Layout.preferredWidth: 140
                text: root.tr("logs.column.level", "Level") + section.logSortArrow("by-level")
                color: section.logSortBy === "by-level" ? root.uiTheme.colorAccent : root.textColor
                font.bold: true
                elide: Text.ElideRight
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: section.setLogSort("by-level") }
            }
            SortHeader {
                theme: root.uiTheme
                onActivated: section.setLogSort("by-category")
                Layout.preferredWidth: 120
                text: root.tr("logs.column.category", "Category") + section.logSortArrow("by-category")
                color: section.logSortBy === "by-category" ? root.uiTheme.colorAccent : root.textColor
                font.bold: true
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: section.setLogSort("by-category") }
            }
            SortHeader {
                theme: root.uiTheme
                onActivated: section.setLogSort("by-kind")
                Layout.preferredWidth: 180
                text: root.tr("logs.column.kind", "Event type") + section.logSortArrow("by-kind")
                color: section.logSortBy === "by-kind" ? root.uiTheme.colorAccent : root.textColor
                font.bold: true
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: section.setLogSort("by-kind") }
            }
            Label {
                Layout.fillWidth: true
                text: root.tr("logs.column.message", "Message")
                color: root.textColor
                font.bold: true
            }
        }
    }

    // D3: Operational ListView
    ListView {
        Layout.fillWidth: true
        Layout.fillHeight: true
        visible: activeTab === "operational"
        clip: true
        spacing: root.uiTheme.spacingXxs
        model: section._logEntriesView
        header: Item {
            visible: section._logEntries.length === 0 && section._logsError === ""
            width: ListView.view ? ListView.view.width : 0
            height: visible ? emptyOp.implicitHeight + root.uiTheme.spacingMd : 0
            Label {
                id: emptyOp
                anchors.centerIn: parent
                text: root.tr("diag.logs.empty", "No log entries")
                color: root.mutedTextColor
            }
        }
        delegate: Frame {
            id: opRow
            width: ListView.view ? ListView.view.width : 0
            height: rowBody.implicitHeight + padding * 2
            padding: root.uiTheme.spacingSm
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            readonly property string _rowPlainText:
                formatCreatedAt(modelData.createdAt)
                    + "\t" + String(modelData.level || "").toUpperCase()
                    + "\t" + String(modelData.category || "")
                    + "\t" + String(modelData.kind || "")
                    + "\t" + formatMessage(modelData)
            // Whole-row right-click → copy entire row as TSV. Lives
            // BEHIND the layout so the message TextEdit's mouse
            // selection still works (TextEdit's MouseArea is on top
            // by virtue of being painted later in z-order).
            MouseArea {
                anchors.fill: parent
                acceptedButtons: Qt.RightButton
                onClicked: function(mouse) {
                    opRowMenu.x = mouse.x
                    opRowMenu.y = mouse.y
                    opRowMenu.open()
                }
            }
            Menu {
                id: opRowMenu
                MenuItem {
                    text: root.tr("action.copy-row", "Copy row")
                    onTriggered: {
                        if (typeof nrrNativeBridge !== "undefined"
                                && nrrNativeBridge
                                && typeof nrrNativeBridge.copyToClipboard === "function") {
                            nrrNativeBridge.copyToClipboard(opRow._rowPlainText)
                            root.statusLine = root.tr("status.copied-to-clipboard", "Copied to clipboard.")
                        }
                    }
                }
                MenuItem {
                    text: root.tr("action.copy-message", "Copy message")
                    onTriggered: {
                        if (typeof nrrNativeBridge !== "undefined"
                                && nrrNativeBridge
                                && typeof nrrNativeBridge.copyToClipboard === "function") {
                            nrrNativeBridge.copyToClipboard(formatMessage(modelData))
                            root.statusLine = root.tr("status.copied-to-clipboard", "Copied to clipboard.")
                        }
                    }
                }
            }
            RowLayout {
                id: rowBody
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm
                Label {
                    Layout.preferredWidth: section.timeColumnWidth
                    text: formatCreatedAt(modelData.createdAt)
                    color: root.mutedTextColor
                }
                Label {
                    Layout.preferredWidth: 140
                    // Level cell uses the same localised label as the
                    // filter dropdown (`diag.logs.level-{slug}`); the
                    // raw slug ("INFO", "WARN") is preserved as
                    // fallback for unexpected values. RU labels are
                    // long words ("Предупреждение") so the column
                    // must be wide enough to avoid overlapping the
                    // category column; elide as a safety net.
                    text: root.tr("diag.logs.level-" + String(modelData.level || ""),
                                  String(modelData.level || "").toUpperCase())
                    color: modelData.level === "error" || modelData.level === "warn"
                        ? root.uiTheme.colorAccent : root.textColor
                    elide: Text.ElideRight
                }
                Label {
                    Layout.preferredWidth: 120
                    text: root.uiRevision >= 0
                        ? Pure.logSlugText(root.tr, "diag.logs.category.", modelData.category) : ""
                    color: root.mutedTextColor
                    elide: Text.ElideRight
                }
                Label {
                    Layout.preferredWidth: 180
                    text: root.uiRevision >= 0
                        ? Pure.logSlugText(root.tr, "diag.logs.kind.", modelData.kind) : ""
                    color: root.textColor
                    elide: Text.ElideRight
                }
                // Message column: TextEdit (read-only) lets the user
                // select + Ctrl+C inline without the right-click menu.
                // Wrapped in TextEdit so each row's content is
                // independently selectable; we forward right-click to
                // the row-level menu by NOT consuming the press.
                TextEdit {
                    Layout.fillWidth: true
                    text: formatMessage(modelData)
                    textFormat: TextEdit.PlainText
                    color: root.textColor
                    wrapMode: TextEdit.Wrap
                    readOnly: true
                    selectByMouse: true
                    selectByKeyboard: true
                    persistentSelection: false
                }
                Label {
                    visible: modelData.hasPayload === true
                    text: "●"
                    color: root.uiTheme.colorAccent
                }
            }
        }
        footer: ThemedButton {
            theme: root.uiTheme
            width: ListView.view ? ListView.view.width : 0
            // Wire to the real pagination path (was a preview
            // no-op). Track the live accumulator cursor, not the cold-start
            // snapshot token, so the button hides when pagination is exhausted.
            visible: section._logsCursor !== ""
            enabled: !section._logsLoading
            text: section._logsLoading
                ? root.tr("logs.pagination.loading", "Loading...")
                : root.tr("action.load-more", "Load more")
            onClicked: section._loadMoreLogs()
        }
    }

    // D4-H: Audit table header. Column widths mirror the delegate.
    Frame {
        Layout.fillWidth: true
        visible: activeTab === "audit"
        padding: root.uiTheme.spacingSm
        background: Rectangle {
            color: root.uiTheme.colorPanel
            border.width: root.uiTheme.borderWidth
            border.color: root.uiTheme.stateDefaultBorder
            radius: root.uiTheme.radiusSm
        }
        RowLayout {
            anchors.fill: parent
            spacing: root.uiTheme.spacingSm
            SortHeader {
                theme: root.uiTheme
                onActivated: section.setAuditSort("by-seq")
                Layout.preferredWidth: 60
                text: root.tr("audit.column.seq", "Seq") + section.auditSortArrow("by-seq")
                color: section.auditSortBy === "by-seq" ? root.uiTheme.colorAccent : root.textColor
                font.bold: true
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: section.setAuditSort("by-seq") }
            }
            SortHeader {
                theme: root.uiTheme
                onActivated: section.setAuditSort("by-time")
                Layout.preferredWidth: section.timeColumnWidth
                text: root.tr("logs.column.time", "Time") + section.auditSortArrow("by-time")
                color: section.auditSortBy === "by-time" ? root.uiTheme.colorAccent : root.textColor
                font.bold: true
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: section.setAuditSort("by-time") }
            }
            SortHeader {
                theme: root.uiTheme
                onActivated: section.setAuditSort("by-kind")
                Layout.preferredWidth: 180
                text: root.tr("audit.column.kind", "Kind") + section.auditSortArrow("by-kind")
                color: section.auditSortBy === "by-kind" ? root.uiTheme.colorAccent : root.textColor
                font.bold: true
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: section.setAuditSort("by-kind") }
            }
            SortHeader {
                theme: root.uiTheme
                onActivated: section.setAuditSort("by-result")
                Layout.preferredWidth: 90
                text: root.tr("audit.column.result", "Result") + section.auditSortArrow("by-result")
                color: section.auditSortBy === "by-result" ? root.uiTheme.colorAccent : root.textColor
                font.bold: true
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: section.setAuditSort("by-result") }
            }
            SortHeader {
                theme: root.uiTheme
                onActivated: section.setAuditSort("by-reason")
                Layout.preferredWidth: 220
                text: root.tr("audit.column.reason", "Reason") + section.auditSortArrow("by-reason")
                color: section.auditSortBy === "by-reason" ? root.uiTheme.colorAccent : root.textColor
                font.bold: true
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: section.setAuditSort("by-reason") }
            }
            SortHeader {
                theme: root.uiTheme
                onActivated: section.setAuditSort("by-revision")
                Layout.fillWidth: true
                text: root.tr("audit.column.revision", "Revision") + section.auditSortArrow("by-revision")
                color: section.auditSortBy === "by-revision" ? root.uiTheme.colorAccent : root.textColor
                font.bold: true
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: section.setAuditSort("by-revision") }
            }
        }
    }

    // D4: Audit ListView
    ListView {
        Layout.fillWidth: true
        Layout.fillHeight: true
        visible: activeTab === "audit"
        clip: true
        spacing: root.uiTheme.spacingXxs
        model: section._auditEntriesView
        header: Item {
            visible: section._auditEntries.length === 0 && section._auditError === ""
            width: ListView.view ? ListView.view.width : 0
            height: visible ? emptyAu.implicitHeight + root.uiTheme.spacingMd : 0
            Label {
                id: emptyAu
                anchors.centerIn: parent
                text: root.tr("diag.audit.empty", "No audit entries")
                color: root.mutedTextColor
            }
        }
        delegate: Frame {
            id: auRow
            width: ListView.view ? ListView.view.width : 0
            padding: root.uiTheme.spacingSm
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            readonly property string _rowPlainText:
                "seq=" + String(modelData.seq || 0)
                    + "\t" + formatCreatedAt(modelData.createdAt)
                    + "\t" + String(modelData.kind || "")
                    + "\t" + String(modelData.result || "")
                    + "\t" + String(modelData.reasonCode || "")
                    + "\t" + (modelData.revisionId ? String(modelData.revisionId) : "")
                    + (modelData.cause ? "\tcause=" + String(modelData.cause) : "")
            MouseArea {
                anchors.fill: parent
                acceptedButtons: Qt.RightButton
                onClicked: function(mouse) {
                    auRowMenu.x = mouse.x
                    auRowMenu.y = mouse.y
                    auRowMenu.open()
                }
            }
            Menu {
                id: auRowMenu
                MenuItem {
                    text: root.tr("action.copy-row", "Copy row")
                    onTriggered: {
                        if (typeof nrrNativeBridge !== "undefined"
                                && nrrNativeBridge
                                && typeof nrrNativeBridge.copyToClipboard === "function") {
                            nrrNativeBridge.copyToClipboard(auRow._rowPlainText)
                            root.statusLine = root.tr("status.copied-to-clipboard", "Copied to clipboard.")
                        }
                    }
                }
            }
            RowLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm
                Label {
                    Layout.preferredWidth: 60
                    text: root.tr("audit.column.seq", "Seq") + " " + String(modelData.seq || 0)
                    color: root.mutedTextColor
                }
                Label {
                    Layout.preferredWidth: section.timeColumnWidth
                    text: formatCreatedAt(modelData.createdAt)
                    color: root.mutedTextColor
                }
                Label {
                    Layout.preferredWidth: 180
                    text: String(modelData.kind || "")
                    color: root.textColor
                    elide: Text.ElideRight
                }
                Label {
                    Layout.preferredWidth: 90
                    text: String(modelData.result || "")
                    color: modelData.result === "failure" || modelData.result === "blocked"
                        ? root.uiTheme.colorAccent : root.textColor
                }
                ColumnLayout {
                    Layout.preferredWidth: 220
                    Layout.maximumWidth: 220
                    spacing: 0
                    TextEdit {
                        Layout.fillWidth: true
                        text: String(modelData.reasonCode || "")
                        color: root.mutedTextColor
                        wrapMode: TextEdit.NoWrap
                        readOnly: true
                        selectByMouse: true
                        selectByKeyboard: true
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: text !== ""
                        text: section.auditCauseText(modelData.cause)
                        color: root.textColor
                        wrapMode: Text.WordWrap
                    }
                }
                TextEdit {
                    Layout.fillWidth: true
                    text: modelData.revisionId ? String(modelData.revisionId) : ""
                    color: root.mutedTextColor
                    wrapMode: TextEdit.NoWrap
                    readOnly: true
                    selectByMouse: true
                    selectByKeyboard: true
                }
            }
        }
        footer: ThemedButton {
            theme: root.uiTheme
            width: ListView.view ? ListView.view.width : 0
            visible: section._auditCursor !== ""
            enabled: !section._auditLoading
            text: section._auditLoading
                ? root.tr("logs.pagination.loading", "Loading...")
                : root.tr("action.load-more", "Load more")
            onClicked: section._loadMoreAudit()
        }
    }
}
