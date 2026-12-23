import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import QtQuick.Dialogs
import "../theme"
import "../components"
import "../lib/pure.js" as Pure
import "../lib/rules.js" as Rules

ColumnLayout {
    id: section
    property var root
    spacing: root.uiTheme.spacingMd

    // Sort: which column drives the order, and direction.
    // Filter: status (all/enabled-only/disabled-only) and type (all + 4 designed
    // categories). Search: case-insensitive substring across matchValue + comment.
    property string sortBy: "by-display-order"
    property string sortDir: "asc"
    property string filterEnabled: "all"
    /// How many rules the backend validator refuses, across the WHOLE set —
    /// not just the rows the current filter shows.
    ///
    /// Counted in the pass that rebuilds the display, so it costs nothing extra
    /// and cannot go stale while the table is right. Imported rows carry the
    /// same verdict roles as rows read back from the service, so one number
    /// covers both origins.
    property int invalidRuleCount: 0
    // Rows refused because the value is another type's, as "value: from → to"
    // lines for the "Move all" banner.
    property var misplacedRules: []
    property string filterType: "all"
    property string filterRoute: "all"      // фильтр по маршруту
    /// Show only rules the service authored (they carry an origin tag; a rule
    /// the user typed carries none).
    property bool filterAutoAddedOnly: false
    // Rules that do not work (a value no rule set may apply) are kept and
    // shown; switched off, the table leaves them out.
    property bool showNotWorking: true
    /// Another OS's programs in the rules files, per route: read-only rows the
    /// table shows after its own, never applied, sent or written from.
    property var otherOsByRoute: ({ "primary": [], "secondary": [] })
    property string searchText: ""

    // ── «Recent»: what the user changed lately, told by the service ──
    // Asked for only while the filter is on; the service compares its stored
    // revisions of the user's own rules. Rows match by type and value.
    property bool filterRecent: false
    /// "hour", "today" or "week".
    property string recentPeriod: "today"
    property bool recentLoading: false
    /// Wire error code of the last read, "" when it answered.
    property string recentFailure: ""
    /// Rule key → { kind: "added" | "changed", at, tip }.
    property var recentByKey: ({})
    /// Replaced sets, newest first: { at, count, members: [table row] }.
    property var recentReplaced: []
    /// Rules that left the set: { at, row: table row, existsNow }.
    property var recentDeleted: []
    /// Unix seconds the stored history begins at when it is shorter than the
    /// period, else 0.
    property double recentHistoryStart: 0
    property bool recentTruncated: false
    /// Bumped on every display rebuild, so bindings that read the master
    /// model (a restore button) re-evaluate.
    property int modelRevision: 0

    function _recentNow() { return Math.floor(Date.now() / 1000) }
    function _recentOffset(at) { return -new Date(Number(at || 0) * 1000).getTimezoneOffset() }
    function recentTimeText(at) {
        var now = section._recentNow()
        return Pure.recentChangeTime(at, section._recentOffset(at), now, section._recentOffset(now),
            root.tr("rules.recent.yesterday", "yesterday {time}"))
    }
    function recentStampText(at) {
        return Pure.recentChangeStamp(at, section._recentOffset(at))
    }

    /// The tooltip of a changed rule: what it was before, line by line.
    function _recentPreviousText(row, previous) {
        var lines = []
        var was = String(previous["target-route"] || "")
        if (was !== "" && was !== String(row.targetRoute || "")) {
            lines.push(root.tr("rules.recent.previous-route", "Connection: {from} → {to}")
                .replace("{from}", root.routeLabel(was))
                .replace("{to}", root.routeLabel(String(row.targetRoute || ""))))
        }
        if ((previous.enabled !== false) !== (row.enabled !== false)) {
            lines.push(row.enabled !== false
                ? root.tr("rules.recent.previous-off", "Was switched off")
                : root.tr("rules.recent.previous-on", "Was switched on"))
        }
        if ((previous.verify === true) !== (row.verify === true)) {
            lines.push(row.verify === true
                ? root.tr("rules.recent.previous-sure", "Was not being checked")
                : root.tr("rules.recent.previous-unsure", "Was being checked"))
        }
        return lines.join("\n")
    }

    /// Ask the service for the changes of the chosen period.
    function refreshRecent() {
        if (!section.filterRecent) return
        if (!root.rpc || typeof root.rpc.rpcRulesRecentChangesList !== "function") {
            section.recentFailure = "transport-disconnected"
            return
        }
        var now = section._recentNow()
        var since = Pure.recentPeriodSince(section.recentPeriod, now, section._recentOffset(now))
        var corr = root.rpc.rpcRulesRecentChangesList(since)
        if (!corr) {
            section.recentFailure = "transport-disconnected"
            return
        }
        section.recentLoading = true
        var asked = section.recentPeriod
        root.rpc.registerRpcCallback(corr, function(ok, payload, code) {
            if (asked !== section.recentPeriod || !section.filterRecent) return
            section.recentLoading = false
            if (!ok || !payload) {
                section.recentFailure = String(code || "unknown")
                section._applyRecent(null)
                return
            }
            section.recentFailure = ""
            section._applyRecent(payload)
        })
    }

    function _applyRecent(payload) {
        var byKey = ({})
        var replaced = []
        var deleted = []
        var changes = payload ? (payload.changes || []) : []
        for (var i = 0; i < changes.length; i += 1) {
            var ev = changes[i] || {}
            var kind = String(ev.kind || "")
            var at = Number(ev.at || 0)
            if (kind === "replaced") {
                var members = []
                var wire = ev.members || []
                for (var m = 0; m < wire.length; m += 1) members.push(root._serviceRuleRowToModelRow(wire[m]))
                replaced.push({ at: at, count: Number(ev.count || 0), members: members })
                continue
            }
            if (!ev.rule) continue
            var row = root._serviceRuleRowToModelRow(ev.rule)
            if (kind === "deleted") {
                deleted.push({ at: at, row: row, existsNow: ev["exists-now"] === true })
                continue
            }
            if (kind !== "added" && kind !== "changed") continue
            var key = Rules.ruleValueKey(row)
            if (byKey[key]) continue
            byKey[key] = { kind: kind, at: at,
                tip: kind === "changed" ? section._recentPreviousText(row, ev.previous || {}) : "" }
        }
        section.recentByKey = byKey
        section.recentReplaced = replaced
        section.recentDeleted = deleted
        section.recentHistoryStart = payload ? Number(payload["history-starts-at"] || 0) : 0
        section.recentTruncated = !!payload && payload.truncated === true
        section.scheduleRebuild()
    }

    function _clearRecent() {
        section.recentByKey = ({})
        section.recentReplaced = []
        section.recentDeleted = []
        section.recentHistoryStart = 0
        section.recentTruncated = false
        section.recentFailure = ""
        section.recentLoading = false
    }

    onFilterRecentChanged: {
        if (section.filterRecent) section.refreshRecent()
        else section._clearRecent()
        section.scheduleRebuild()
    }
    onRecentPeriodChanged: section.refreshRecent()

    /// A deleted rule can come back while nothing with its type and value is
    /// in the list.
    function recentRestorable(entry) {
        if (!entry || section.rulesLocked || !root.rulesModel) return false
        var key = Rules.ruleValueKey(entry.row)
        for (var i = 0; i < root.rulesModel.count; i += 1) {
            if (Rules.ruleValueKey(root.rulesModel.get(i)) === key) return false
        }
        return true
    }

    /// «Вернуть»: the rule goes back into the list as it was before it went —
    /// route, switch, `?` and note — and reaches the service with the next
    /// apply, like any edit.
    function restoreRecentDeleted(entry) {
        if (section._refuseWhenLocked()) return
        if (!section.recentRestorable(entry)) return
        if (typeof root.userRuleCount === "function"
                && root.userRuleCount() >= root.freeRulesMaxCount) {
            root.statusLine = root.tr("status.rules-limit-reached",
                "Up to {max} active rules are supported.")
                .replace("{max}", String(root.freeRulesMaxCount))
            return
        }
        var row = {}
        for (var f in entry.row) row[f] = entry.row[f]
        row.id = root.nextFreeRuleId()
        root.rulesModel.append(row)
        if (String(row.comment || "") !== "" && typeof root._sidecarWriteCommentForRow === "function")
            root._sidecarWriteCommentForRow(row)
        root.rulesModelEdited()
        if (typeof root._recomputeRulesDirty === "function") root._recomputeRulesDirty()
        root.statusLine = root.tr("rules.recent.restored",
                "Rule put back: {value}. Apply the changes to bring it into force.")
            .replace("{value}", Pure.displayText(row.matchValue))
    }

    /// True while an administrator has turned rule editing off for this
    /// machine. Everything that would change or push rules is disabled;
    /// viewing, searching, filtering and exporting stay available. The real
    /// refusal lives in the service — this only stops the user composing a
    /// change that is guaranteed to bounce.
    readonly property bool rulesLocked: root.ruleEditsLocked === true

    /// Refuse a rule-changing action while the lock is on and say why.
    /// Returns true when the caller must stop. Every entry point that is not
    /// a plain button (menu item, double-click, keyboard) goes through it, so
    /// disabling the buttons is a courtesy rather than the only barrier.
    function _refuseWhenLocked() {
        if (!section.rulesLocked) return false
        root.statusLine = root.managedPolicyRecoveryRequired ? root.managedPolicyRecoveryText : root.tr("errors.rules-locked",
            "Your administrator manages the routing rules on this computer, so they cannot be changed here.")
        return true
    }

    // ──  — MODEL-LEVEL filtering+sorting ──────────
    // The ListView binds to `displayModel`, which contains ONLY the rows that
    // pass the current filter, already sorted. This restores proper ListView
    // virtualization: it realizes ~one viewport of delegates (~15), never 300.
    //
    // The previous design filtered via per-delegate `visible:false` + height 0.
    // To lay that out, the ListView had to REALIZE hidden rows just to measure
    // them as zero — so "all types" (300 visible) built heavy delegates en
    // masse and hung the app, and sort rebound every realized delegate. Moving
    // the filter/sort to the model removes that entirely.
    //
    // `root.rulesModel` stays the master / source-of-truth (edited in place:
    // add / remove / toggle / move). Every displayModel row carries `masterId`
    // (= the rule id, a stable R-NNNN) so the delegate maps back to the master
    // for selection and edits.
    /// True while a main-route check is in flight: from the request until the
    /// service reports nothing left to answer.
    property bool mainRouteCheckBusy: false
    /// Hosts the running check was accepted for; the progress line counts
    /// down from it.
    property int mainRouteCheckTotal: 0
    /// The hosts the last check sent, for the summary at its end.
    property var mainRouteCheckHosts: []
    /// The "Main route" column shows once there is something to put in it:
    /// a mark on any row, or a check started in this session.
    property bool mainRouteCheckRan: false
    property bool mainRouteColumnVisible: false

    /// Ask the service whether the main route reaches the addresses of the
    /// additional-route rules — the only rules the answer says something
    /// about. Hosts with nothing resolved yet come back marked as such rather
    /// than resolved on the spot.
    function _checkMainRoute() {
        if (section.mainRouteCheckBusy) return
        if (!root.bridgeAvailable
                || typeof root.rpc.rpcAutoRuleCandidatesProbe !== "function") {
            root.statusLine = root.tr("status.bindings-require-service",
                "Adapter bindings can only be changed while the background service is running.")
            return
        }
        var rows = []
        for (var i = 0; i < root.rulesModel.count; i += 1) {
            var entry = root.rulesModel.get(i)
            rows.push({
                ruleType: entry.ruleType,
                matchValue: entry.matchValue,
                aceMatchValue: entry.aceMatchValue,
                targetRoute: entry.targetRoute,
                enabled: entry.enabled
            })
        }
        var hosts = Rules.mainRouteCheckHosts(rows)
        if (hosts.length === 0) {
            root.statusLine = root.tr("rules.main-route.nothing-to-check",
                "There are no address rules on the additional connection to check.")
            return
        }
        var corr = root.rpc.rpcAutoRuleCandidatesProbe({ "rule-hostnames": hosts })
        if (!corr || corr === "") return
        section.mainRouteCheckBusy = true
        section.mainRouteCheckRan = true
        section.mainRouteCheckHosts = hosts
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (!ok) {
                section.mainRouteCheckBusy = false
                root.statusLine = root.ipcErrorLabel(code)
                return
            }
            var accepted = Number((payload || {}).accepted || 0)
            section.mainRouteCheckTotal = accepted
            if (accepted === 0) {
                section.mainRouteCheckBusy = false
                root.statusLine = root.tr("rules.main-route.check-nothing",
                    "Nothing to check: these addresses were checked recently, or none of them has been resolved yet.")
                // Hosts with no known address are marked at once.
                root.refreshMainRouteMarks()
                return
            }
            root.statusLine = root.tr("rules.main-route.check-started",
                    "Checking {count} addresses over the main connection...")
                .replace("{count}", String(accepted))
            mainRoutePoll.polls = 0
            mainRoutePoll.restart()
        })
    }

    /// The summary once the service has answered every host: counted per
    /// host, since one host can stand behind several rows.
    function _reportMainRouteCheckDone() {
        var wanted = ({})
        for (var h = 0; h < section.mainRouteCheckHosts.length; h += 1) {
            wanted[section.mainRouteCheckHosts[h]] = true
        }
        var seen = ({})
        var answered = 0
        var silent = 0
        for (var i = 0; i < root.rulesModel.count; i += 1) {
            var entry = root.rulesModel.get(i)
            var host = String(entry.aceMatchValue || entry.matchValue || "")
                .trim().replace(/^\*\./, "").toLowerCase()
            if (!wanted[host] || seen[host]) continue
            seen[host] = true
            var mark = String(entry.mainRoute || "")
            if (mark === "answered") answered += 1
            else if (mark === "silent") silent += 1
        }
        var total = section.mainRouteCheckHosts.length
        root.statusLine = root.tr("rules.main-route.check-done",
                "Main connection check finished: reaches {answered}, does not reach {silent}, not checked {other}.")
            .replace("{answered}", String(answered))
            .replace("{silent}", String(silent))
            .replace("{other}", String(Math.max(0, total - answered - silent)))
    }

    /// Follows the running check: marks arrive with each rules read, and the
    /// service says how many hosts are still outstanding. Not a reload — that
    /// would ask to discard unsaved edits.
    Timer {
        id: mainRoutePoll
        interval: 2000
        repeat: true
        // A service that restarts mid-check forgets the check; give up after
        // ten minutes rather than poll forever.
        property int polls: 0
        onTriggered: {
            polls += 1
            if (polls > 300 || typeof root.refreshMainRouteMarks !== "function") {
                stop()
                section.mainRouteCheckBusy = false
                return
            }
            root.refreshMainRouteMarks(function(pending) {
                if (!section.mainRouteCheckBusy) return
                if (pending > 0) {
                    var total = section.mainRouteCheckTotal
                    root.statusLine = root.tr("rules.main-route.check-progress",
                            "Checking addresses over the main connection: {done} of {total}...")
                        .replace("{done}", String(Math.max(0, total - pending)))
                        .replace("{total}", String(total))
                    return
                }
                mainRoutePoll.stop()
                section.mainRouteCheckBusy = false
                section._reportMainRouteCheckDone()
            })
        }
    }

    function rebuildDisplay() {
        if (typeof displayModel === "undefined" || displayModel === null
                || !root.rulesModel) return
        var arr = []
        var invalid = 0
        var misplaced = []
        var marked = false
        var indexByKey = ({})
        for (var i = 0; i < root.rulesModel.count; i += 1) {
            var entry = root.rulesModel.get(i)
            // Before the filter, deliberately: the count answers "how much of
            // my set will not apply", which the current filter must not change.
            if (String(entry.validationStatus || "valid") === "error") {
                invalid += 1
                var movesTo = Rules.misplacedTargetType(entry.validationMessageKey)
                if (movesTo !== "") misplaced.push(Pure.displayText(entry.matchValue) + ": "
                    + root.ruleTypeLabel(entry.ruleType) + " \u2192 " + root.ruleTypeLabel(movesTo))
            }
            if (String(entry.mainRoute || "") !== "") marked = true
            var ruleKey = Rules.mergeKey(entry)
            if (indexByKey[ruleKey] === undefined) indexByKey[ruleKey] = i
            if (!section.passesFilter(entry)) continue
            var snapshot = {}
            var keys = Object.keys(entry)
            for (var k = 0; k < keys.length; k += 1) {
                var v = entry[keys[k]]
                // Skip undefined members. Rows imported from a
                // preset don't carry every role (e.g. `validationMessageArgs`),
                // so reading them back yields undefined; appending an object
                // with an undefined member makes QML's ListModel log
                // "Adding an object with a undefined member does not create a
                // role for it" on EVERY row → log flood. Omit them (the delegate
                // already guards missing roles with `|| ""` / `if (args)`).
                if (v === undefined) continue
                snapshot[keys[k]] = v
            }
            // masterId (rule id) is NOT unique — primary/secondary routes are
            // numbered independently by the service, so R-NNNN can collide
            // across routes. `masterIndex` (position in the master model) IS
            // unique and is what edit / toggle key on. Keeping
            // masterId too only for display/debug.
            snapshot.masterId = String(entry.id || "")
            snapshot.masterIndex = i
            snapshot.ruleKey = ruleKey
            // Every row carries the roles, so the model types them once.
            var recent = section.filterRecent ? section.recentByKey[Rules.ruleValueKey(entry)] : null
            snapshot.recentMark = recent ? recent.kind : ""
            snapshot.recentAt = recent ? recent.at : 0
            snapshot.recentTip = recent ? recent.tip : ""
            var grant = section.overrideFor(entry)
            snapshot.overrideMark = grant ? "granted" : (section.asksOverride(entry) ? "pending" : "")
            // -1: no deadline, until revoked.
            snapshot.overrideUntil = grant && grant["until-ms"] !== undefined
                ? Number(grant["until-ms"]) : -1
            arr.push(snapshot)
        }
        section._followSelection(indexByKey)
        section.invalidRuleCount = invalid
        section.misplacedRules = misplaced
        section.mainRouteColumnVisible = marked || section.mainRouteCheckRan
        // Newest first while «Recent» is on, whatever column the list sorts by.
        if (section.filterRecent) {
            arr.sort(function(a, b) { return (b.recentAt - a.recentAt) || compareRules(a, b) })
        } else {
            arr.sort(compareRules)
        }
        // After the table's own rows, whatever the order: the cursor and every
        // action stop at them (`masterIndex` -1).
        var otherRoutes = ["primary", "secondary"]
        for (var o = 0; o < otherRoutes.length; o += 1) {
            var others = section.otherOsByRoute[otherRoutes[o]] || []
            for (var p = 0; p < others.length; p += 1) {
                if (!section.passesFilter(others[p])) continue
                var other = Object.assign({}, others[p])
                other.masterId = ""
                other.masterIndex = -1
                other.ruleKey = ""
                other.recentMark = ""
                other.recentAt = 0
                other.recentTip = ""
                other.overrideMark = ""
                other.overrideUntil = -1
                arr.push(other)
            }
        }
        section.modelRevision += 1
        displayModel.clear()
        // Single append for the whole snapshot — see `_appendRowsChunked` in
        // Main.qml: the cost is the per-append countChanged, not the rows.
        if (arr.length > 0) displayModel.append(arr)
    }
    // 0 ms coalescing timer: populating `rulesModel` (clear + 300 appends) fires
    // countChanged ~301 times in one batch; restarting a 0 ms timer collapses
    // that into a SINGLE rebuild after the batch settles, instead of 301.
    Timer {
        id: rebuildTimer
        interval: 0
        repeat: false
        onTriggered: section.rebuildDisplay()
    }
    // While `root.rulesBulkLoading` is set (Main.qml's `_refreshRulesFromService`
    // clear+repopulate), every chunk of `rulesModel.append()` calls fires
    // `onCountChanged` below — restarting this 0 ms timer on each chunk instead
    // of once at the end, because `_appendRowsChunked` yields to the event loop
    // (`Qt.callLater`) BETWEEN chunks, giving the timer a chance to fire before
    // the next chunk lands. That turned one populate into ceil(N/75) full
    // `rebuildDisplay()` passes. Hold off entirely while the flag is set; the
    // `onRulesBulkLoadingChanged` handler below fires the single rebuild once
    // the model has fully settled.
    function scheduleRebuild() {
        if (root && root.rulesBulkLoading === true) return
        rebuildTimer.restart()
    }

    /// Re-reads another OS's programs from the sections the launcher keeps
    /// for each rules file; it parses them, the table only shows them.
    function refreshOtherOsRows() {
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.rpcSidecarPassthroughRead !== "function"
                || !root.rpc || typeof root.rpc.registerRpcCallback !== "function") return
        var routes = ["primary", "secondary"]
        for (var r = 0; r < routes.length; r += 1) {
            var corr = nrrNativeBridge.rpcSidecarPassthroughRead(routes[r])
            if (!corr || String(corr) === "") continue
            root.rpc.registerRpcCallback(corr, (function(route) {
                return function(ok, payload) {
                    var found = (ok && payload && payload["other-os-rules"]) || []
                    var rows = []
                    for (var i = 0; i < found.length; i += 1) {
                        var rule = found[i] || {}
                        rows.push({
                            id: "",
                            enabled: rule.enabled === true,
                            ruleType: "application",
                            matchValue: String(rule.value || ""),
                            targetRoute: rule.blocked === true ? "block" : route,
                            verify: false,
                            comment: String(rule.comment || ""),
                            validationStatus: "error",
                            validationMessageKey: "rules.other-os.not-applied",
                            validationMessageArgs: { os: String(rule.os || "") }
                        })
                    }
                    var next = ({ "primary": section.otherOsByRoute.primary,
                                  "secondary": section.otherOsByRoute.secondary })
                    next[route] = rows
                    section.otherOsByRoute = next
                    section.scheduleRebuild()
                }
            })(routes[r]))
        }
    }

    // Per-row edit / toggle key on the MASTER INDEX (unique), not the
    // rule id (which collides across routes). The delegate passes
    // `model.masterIndex`, captured in `rebuildDisplay`.
    function _setRuleEnabledAt(masterIndex, enabled) {
        if (section._refuseWhenLocked()) return
        if (masterIndex < 0 || !root.rulesModel
                || masterIndex >= root.rulesModel.count) return
        root.rulesModel.setProperty(masterIndex, "enabled", !!enabled)
        if (typeof root.setUnsavedChanges === "function") {
            root._recomputeRulesDirty()
        }
    }

    // ── Rules applied despite the protection of system programs ──
    // The service lists the caller's confirmations in the snapshot; a row and
    // its confirmation meet through one key (`Rules.ruleOverrideKey`).
    property var overrideByKey: ({})
    property string _overridesSig: ""
    /// The clock the "time left" marks read; moves once a minute.
    property double overrideNow: Date.now()

    function _platformOs() {
        return root.platformProfile ? String(root.platformProfile.os || "") : ""
    }
    function _reindexOverrides() {
        var list = (root.routingState && root.routingState.ruleOverrides) || []
        var sig = JSON.stringify(list)
        if (sig === section._overridesSig) return false
        section._overridesSig = sig
        var byKey = ({})
        for (var i = 0; i < list.length; i += 1) {
            var grant = list[i] || {}
            var key = Rules.ruleOverrideKey("application", String(grant.value || ""),
                String(grant.route || ""), section._platformOs())
            if (key !== "") byKey[key] = grant
        }
        section.overrideByKey = byKey
        return true
    }
    /// The confirmation the service holds for this row, or null.
    function overrideFor(item) {
        if (!item) return null
        var key = Rules.ruleOverrideKey(String(item.ruleType || ""), String(item.matchValue || ""),
            String(item.targetRoute || ""), section._platformOs())
        return key !== "" && section.overrideByKey[key] ? section.overrideByKey[key] : null
    }
    /// The row asks to apply despite the protection and waits for it.
    function asksOverride(item) {
        return !!item && String(item.validationMessageKey || "")
            === "rules.validation.match-value-warning.override-requested"
    }
    function overrideLeftText(until) {
        var left = Rules.overrideRemaining(Number(until) >= 0 ? Number(until) : null,
            section.overrideNow)
        return root.tr("rules.override.left." + left.kind, left.kind)
            .replace("{count}", String(left.count))
    }
    function overrideBadgeText(mark, until) {
        if (String(mark) === "granted")
            return root.tr("rules.override.badge.granted", "Allowed despite protection · {left}")
                .replace("{left}", section.overrideLeftText(until))
        if (String(mark) === "pending")
            return root.tr("rules.override.badge.pending", "Needs your confirmation")
        return ""
    }
    function openOverrideConfirm(masterIndex) {
        if (masterIndex < 0 || !root.rulesModel || masterIndex >= root.rulesModel.count) return
        var row = root.rulesModel.get(masterIndex)
        overrideConfirmDialog.openFor(String(row.matchValue || ""), String(row.targetRoute || ""))
    }
    function revokeOverride(masterIndex) {
        if (masterIndex < 0 || !root.rulesModel || masterIndex >= root.rulesModel.count) return
        var row = root.rulesModel.get(masterIndex)
        var value = String(row.matchValue || "")
        var corr = root.rpc && typeof root.rpc.rpcRulesOverrideRevoke === "function"
            ? root.rpc.rpcRulesOverrideRevoke(value, String(row.targetRoute || "")) : ""
        if (!corr) {
            root.statusLine = root.ipcErrorLabel("transport-disconnected")
            return
        }
        root.rpc.registerRpcCallback(corr, function(ok, payload, code) {
            if (!ok) {
                root.statusLine = root.ipcErrorLabel(code)
                return
            }
            root.statusLine = root.tr("rules.override.revoked", "The protection holds {value} again.")
                .replace("{value}", Pure.displayText(value))
            if (typeof root.refreshUnenforcedAppRules === "function") root.refreshUnenforcedAppRules()
        })
    }
    Connections {
        target: root
        function onRoutingStateChanged() {
            if (section._reindexOverrides()) section.scheduleRebuild()
        }
    }
    Timer {
        interval: 60000
        repeat: true
        running: section.visible && Object.keys(section.overrideByKey).length > 0
        onTriggered: section.overrideNow = Date.now()
    }
    RuleOverrideConfirmDialog {
        id: overrideConfirmDialog
        ownerRoot: root
        parent: Overlay.overlay
        onGranted: function(grant) {
            if (grant) {
                root.statusLine = root.tr("rules.override.granted",
                        "{value} applies despite the protection: {left}.")
                    .replace("{value}", Pure.displayText(String(grant.value || "")))
                    .replace("{left}", section.overrideLeftText(
                        grant["until-ms"] !== undefined ? Number(grant["until-ms"]) : -1))
            }
            if (typeof root.refreshUnenforcedAppRules === "function") root.refreshUnenforcedAppRules()
        }
    }

    onFilterTypeChanged:    scheduleRebuild()
    onFilterEnabledChanged: scheduleRebuild()
    onShowNotWorkingChanged: scheduleRebuild()
    onFilterRouteChanged:   scheduleRebuild()
    onFilterAutoAddedOnlyChanged: scheduleRebuild()
    onSearchTextChanged:    scheduleRebuild()
    Component.onCompleted: {
        section._reindexOverrides()
        section.refreshOtherOsRows()
        rebuildDisplay()
        if (typeof root.refreshRulesOverlaps === "function") root.refreshRulesOverlaps()
    }
    Connections {
        target: root ? root.rulesModel : null
        // External row add/remove/reset (snapshot bind, preset import, clear).
        // In-place edits (toggle / move) call scheduleRebuild() from their
        // handlers since those don't change the row count.
        function onCountChanged() { section.scheduleRebuild() }
    }
    Connections {
        // A single-rule dialog edit (saveRule →
        // rulesModel.set) does not change the row count, so onCountChanged
        // above can't see it. The window emits rulesModelEdited() after every
        // edit; rebuild the display snapshot so the change shows immediately
        // (this is what previously only happened on a manual re-search).
        target: root
        function onRulesModelEdited() { section.scheduleRebuild() }
        function onPassthroughRevisionChanged() { section.refreshOtherOsRows() }
        // Bulk-load settle signal — see `scheduleRebuild()` doc comment above.
        // `rulesBulkLoading` flips true→false exactly once per service
        // refetch/import, AFTER the model is fully populated and overlaid;
        // this is the single rebuild that replaces the ceil(N/75) per-chunk
        // ones. Guard against the false→false no-op some property-write
        // patterns produce (QML still emits the signal only on an actual
        // value change, but the boolean condition here is the belt to that
        // suspenders).
        function onRulesBulkLoadingChanged() {
            if (root && root.rulesBulkLoading === false) {
                section.rebuildDisplay()
                if (typeof root.refreshRulesOverlaps === "function") root.refreshRulesOverlaps()
                // The set the service holds was read again: an apply may be in it.
                section.refreshRecent()
            }
        }
        // A set was written into the folder from Settings. The folder PATH is
        // unchanged, so `onPresetsSourceDirChanged` below stays silent and the
        // dropdown would keep listing yesterday's sets until a restart.
        function onPresetSetsChanged() {
            if (!section._presetRowReady) return
            section._refreshBundledPresetSelection()
        }
    }

    // Sets can also appear without the app touching the folder at all (copied
    // in Explorer), and nothing signals that. Re-enumerating whenever the user
    // comes back to this screen is cheap and covers it.
    onVisibleChanged: {
        if (!visible) return
        section.refreshRecent()
        // Cheap local pass; the count drives the "Remove covered rules" button,
        // so it has to reflect the table the user is looking at right now.
        if (typeof root.refreshRulesOverlaps === "function") root.refreshRulesOverlaps()
        if (!section._presetRowReady) return
        section._refreshBundledPresetSelection()
    }

    // Bundled-preset quick-load. `_bundledPresets`
    // is the parsed `nrrNativeBridge.listAllPresets()` array
    // ([{country, pack, label}]); `_bundledPresetLabels` is the parallel
    // `country_pack` label list driving the dropdown model (same index).
    property var _bundledPresets: []
    property var _bundledPresetLabels: []
    // True while the dropdown lists rule sets from the user's OWN folder
    // (Settings -> Presets) rather than the sets shipped with the app. Drives
    // both the preset-root override passed to the bridge and the default
    // selection (the locale heuristic is meaningless for user sets).
    property bool _userPresetsActive: false
    // Guard so the folder-change handler below cannot touch the combo before
    // the row exists (property change handlers fire during creation).
    property bool _presetRowReady: false
    // Folder the quick-load dropdown reads from; empty = the shipped sets.
    // `uiRevision >= 0` forces re-evaluation on every prefs write, so
    // repointing the folder in Settings re-fills the dropdown without a
    // restart.
    readonly property string presetsSourceDir: root.uiRevision >= 0
        ? String(root.prefs.userPresetsDir || "") : ""
    onPresetsSourceDirChanged: {
        if (!section._presetRowReady) return
        section._refreshBundledPresetSelection()
    }
    // The remembered pick, watched the same way as the folder above. The combo
    // completes BEFORE the window binds the cold-start preferences (children
    // complete first), so at that point the stored choice is not readable yet;
    // this fires when it arrives and re-selects. Without it a remembered
    // shipped-set choice would lose to the locale default on every launch.
    readonly property string rememberedPresetKey: root.uiRevision >= 0
        ? String(root.prefs.selectedPresetSet || "") : ""
    onRememberedPresetKeyChanged: {
        if (!section._presetRowReady) return
        section._refreshBundledPresetSelection()
    }

    // User-resizable column widths (px). Header drag handles mutate these;
    // every delegate cell binds to the same property so the table stays
    // aligned. Minimums prevent columns from collapsing into invisibility.
    // Defaults: ID is just R-NNNN (≤ 56 px text), Type fits the longest
    // localized label ("Точный IP" ≈ 90 px, "Application" ≈ 95 px, "Зона"
    // shortest), Match holds the longest typical value (FQDN/wildcard, IPv4),
    // Route fits "Дополнительный" (≈ 130 px). Comment column is fillWidth
    // so it absorbs the remainder. Each can be dragged by the user.
    property int colIdWidth: 70
    property int colTypeWidth: 130
    property int colMatchWidth: 200
    property int colRouteWidth: 130
    property int colMainRouteWidth: 170
    readonly property int columnMinWidth: 60

    // Natural pixel width of all table
    // columns. Drives the horizontal Flickable's contentWidth: when the
    // user drags columns wider than the viewport this exceeds it and a
    // horizontal scrollbar appears; otherwise the comment column (fillWidth)
    // absorbs the slack exactly as before. Sum = selection(32) + ID + Type
    // + Match + the route-icon spacer(20) + Route + enable(28) + the three
    // 6px resize handles + a comment minimum, plus the RowLayout gaps and
    // the Frame padding on both sides.
    readonly property int commentMinWidth: 160
    readonly property int tableContentWidth: {
        var cells = 32 + colIdWidth + 6 + colTypeWidth + 6 + colMatchWidth + 6
            + 20 + colRouteWidth + 28
            + (mainRouteColumnVisible ? colMainRouteWidth : 0)
        var gaps = root.uiTheme.spacingMd * (mainRouteColumnVisible ? 10 : 9)
        var pad = root.uiTheme.spacingSm * 2
        return cells + commentMinWidth + gaps + pad
    }

    // Multi-row selection for bulk operations (delete / enable / disable /
    // move-to-route), keyed by the rule itself (`Rules.mergeKey`: type, value,
    // route). A row number or an `R-NNNN` id is not the rule: a removal, a
    // re-read or a rule added from elsewhere shifts both, and the checks would
    // land on other rules. A rule that is gone leaves the selection
    // (`_followSelection`). The count is kept apart so bindings observe it
    // cheaply.
    property var selectedRowIds: ({})
    property int selectedCount: 0

    /// Open the selected rule for editing, from the keyboard or a double click.
    function _editSelectedRule() {
        if (root.selectedRule < 0 || section.rulesLocked) return
        root.editingRule = root.selectedRule
        root.ruleDialog.resetForEdit()
        root.ruleDialog.open()
    }

    function _ruleKeyAt(masterIndex) {
        if (masterIndex < 0 || !root.rulesModel || masterIndex >= root.rulesModel.count) return ""
        return Rules.mergeKey(root.rulesModel.get(masterIndex))
    }

    function _uniqueVisibleOverlapRule(route, id) {
        if (!id || (route !== "primary" && route !== "secondary")) return -1
        var master = -1
        for (var i = 0; i < root.rulesModel.count; i += 1) {
            var row = root.rulesModel.get(i)
            if (String(row.id) !== id || Rules.routeBucket(row.targetRoute) !== route) continue
            if (master >= 0) return -1
            master = i
        }
        if (master < 0 || !section.passesFilter(root.rulesModel.get(master))) return -1
        var key = section._ruleKeyAt(master)
        for (var at = 0; at < root.rulesModel.count; at += 1) {
            if (at !== master && section._ruleKeyAt(at) === key) return -1
        }
        for (var j = 0; j < displayModel.count; j += 1) {
            var shown = displayModel.get(j)
            if (shown.masterIndex === master && shown.masterId === id
                    && shown.ruleKey === key) return j
        }
        return -1
    }

    function focusCoveredRule(pair) {
        var parent = _uniqueVisibleOverlapRule(pair["apex-route"], pair["apex-rule-id"])
        var child = _uniqueVisibleOverlapRule(pair["covered-route"], pair["covered-rule-id"])
        if (parent < 0 || child < 0) return false
        rulesListView.currentIndex = child
        root.selectedRule = displayModel.get(child).masterIndex
        rulesListView.positionViewAtIndex(child, ListView.Contain)
        return true
    }
    /// After every change of the list: drop the rules that left it, and keep
    /// the single selection on its rule wherever that rule now stands.
    function _followSelection(indexByKey) {
        var kept = ({})
        var count = 0
        for (var key in section.selectedRowIds) {
            if (indexByKey[key] === undefined) continue
            kept[key] = true
            count += 1
        }
        if (count !== section.selectedCount) {
            section.selectedRowIds = kept
            section.selectedCount = count
        }
        root.followSelectedRule(indexByKey)
    }
    function _setRowSelected(masterIndex, selected) {
        var key = _ruleKeyAt(masterIndex)
        if (key === "") return
        var copy = Object.assign({}, section.selectedRowIds)
        if (selected) {
            if (!copy[key]) section.selectedCount += 1
            copy[key] = true
        } else {
            if (copy[key]) section.selectedCount -= 1
            delete copy[key]
        }
        section.selectedRowIds = copy
        if (section.selectedCount < 0) section.selectedCount = 0
    }
    function _clearSelection() {
        if (section.selectedCount === 0) return
        section.selectedRowIds = ({})
        section.selectedCount = 0
    }
    // Visible-row selection summary used by the header tri-state checkbox.
    // Returns: 0 — none of the visible rows are selected; 1 — every visible
    // row is selected; 2 — some but not all visible rows are selected.
    ///
    /// Reads `displayModel` — the already-filtered rows — and NOT the master
    /// model. The tri-state header binds to this, so scanning the master would
    /// re-filter every rule on every `rulesModel.append()`: a 330-rule load ran
    /// the filter ~54 000 times and spent seconds inside `append`. The display
    /// model changes once per rebuild, which is exactly when the answer can
    /// change.
    function _visibleSelectionState() {
        if (typeof displayModel === "undefined" || displayModel === null) return 0
        var anySelected = false
        var anyUnselected = false
        var sawAnyVisible = false
        for (var i = 0; i < displayModel.count; i += 1) {
            var vis = displayModel.get(i)
            // Another OS's rows take no selection.
            if (!vis || String(vis.ruleKey || "") === "") continue
            sawAnyVisible = true
            if (section.selectedRowIds[String(vis.ruleKey || "")]) anySelected = true
            else anyUnselected = true
            if (anySelected && anyUnselected) return 2
        }
        if (!sawAnyVisible) return 0
        if (anySelected && !anyUnselected) return 1
        if (anySelected && anyUnselected) return 2
        return 0
    }
    // Header tri-state toggle: if any visible row is selected, clear the
    // selection of visible rows; otherwise select every visible row.
    function _toggleSelectAllVisible() {
        if (typeof displayModel === "undefined" || displayModel === null) return
        var state = _visibleSelectionState()
        var copy = Object.assign({}, section.selectedRowIds)
        var count = section.selectedCount
        for (var i = 0; i < displayModel.count; i += 1) {
            var vis = displayModel.get(i)
            if (!vis) continue
            var key = String(vis.ruleKey || "")
            if (key === "") continue
            if (state === 0) {
                if (!copy[key]) count += 1
                copy[key] = true
            } else {
                if (copy[key]) count -= 1
                delete copy[key]
            }
        }
        section.selectedRowIds = copy
        section.selectedCount = Math.max(0, count)
    }
    function _selectedRowIndicesDescending() {
        if (!root.rulesModel) return []
        var indices = []
        for (var i = 0; i < root.rulesModel.count; i += 1) {
            if (section.selectedRowIds[_ruleKeyAt(i)]) indices.push(i)
        }
        indices.sort(function(a, b) { return b - a })
        return indices
    }
    function _bulkSetEnabledSelected(enabled) {
        if (section._refuseWhenLocked()) return
        var indices = _selectedRowIndicesDescending()
        if (indices.length === 0) return
        for (var i = 0; i < indices.length; i += 1) {
            root.rulesModel.setProperty(indices[i], "enabled", !!enabled)
        }
        section.scheduleRebuild()
        if (typeof root.setUnsavedChanges === "function") {
            root._recomputeRulesDirty()
        }
        root.statusLine = enabled
            ? root.tr("status.rules-bulk-enabled",
                "{n} rule(s) enabled.").replace("{n}", String(indices.length))
            : root.tr("status.rules-bulk-disabled",
                "{n} rule(s) disabled.").replace("{n}", String(indices.length))
    }
    function _bulkMoveSelectedToRoute(route) {
        if (section._refuseWhenLocked()) return
        var indices = _selectedRowIndicesDescending()
        if (indices.length === 0) return
        // Whitelist the three valid slugs — do NOT coerce unknown values to
        // "primary" (that would silently drop a bulk-move-to-block).
        var target = (route === "secondary" || route === "block") ? route : "primary"
        for (var i = 0; i < indices.length; i += 1) {
            root.rulesModel.setProperty(indices[i], "targetRoute", target)
            // A block takes no `?`; it must not come back on a later move.
            if (target === "block" && root.rulesModel.get(indices[i]).verify === true)
                root.rulesModel.setProperty(indices[i], "verify", false)
            root.rejudgeRowRoute(indices[i])
        }
        // The route is part of a rule's key: the moved rules stay selected
        // under their new one.
        var moved = ({})
        for (var m = 0; m < indices.length; m += 1) moved[_ruleKeyAt(indices[m])] = true
        section.selectedRowIds = moved
        section.selectedCount = Object.keys(moved).length
        if (indices.indexOf(root.selectedRule) >= 0)
            root.selectedRuleKey = _ruleKeyAt(root.selectedRule)
        section.scheduleRebuild()
        if (typeof root.setUnsavedChanges === "function") {
            root._recomputeRulesDirty()
        }
        root.statusLine = target === "block"
            ? root.tr("status.rules-bulk-denied", "{n} rule(s) now deny their traffic.")
                .replace("{n}", String(indices.length))
            : root.tr("status.rules-bulk-moved", "{n} rule(s) moved to {route}.")
                .replace("{n}", String(indices.length))
                .replace("{route}", root.routeLabel(target))
    }
    function _bulkDeleteSelected() {
        if (section._refuseWhenLocked()) return
        var indices = _selectedRowIndicesDescending()
        if (indices.length === 0) return
        for (var i = 0; i < indices.length; i += 1) {
            root.rulesModel.remove(indices[i])
        }
        section._clearSelection()
        root.selectedRule = -1
        if (typeof root.setUnsavedChanges === "function") {
            root._recomputeRulesDirty()
        }
        root.statusLine = root.tr("status.rules-bulk-deleted",
            "{n} rule(s) deleted.").replace("{n}", String(indices.length))
    }

    // The decisions live in `rules.js`, shared with the terminal client.
    function passesFilter(item) {
        if (!item) return false
        return Rules.rulePassesFilters(item, {
            status: section.filterEnabled,
            type: section.filterType,
            route: section.filterRoute,
            autoOnly: section.filterAutoAddedOnly,
            hideNotWorking: !section.showNotWorking,
            recentOnly: section.filterRecent,
            search: section.searchText
        }, function () { return section.overrideFor(item) !== null },
           function () { return !!section.recentByKey[Rules.ruleValueKey(item)] })
    }
    function compareRules(a, b) {
        return Rules.compareRuleRows(a, b, section.sortBy, section.sortDir)
    }
    // Sorting now happens inside `rebuildDisplay()` (it sorts the
    // filtered snapshot with `compareRules` before populating `displayModel`).
    // `applySort` just triggers a rebuild. The master `rulesModel` is never
    // reordered — display order is a pure view concern, so selection survives.
    function applySort() { section.rebuildDisplay() }
    function setSortBy(column) {
        if (section.sortBy === column) {
            section.sortDir = (section.sortDir === "asc") ? "desc" : "asc"
        } else {
            section.sortBy = column
            section.sortDir = "asc"
        }
        if (sortCombo.currentIndex !== sortCombo.indexOfValue(column)) {
            var idx = Pure.optionIndexByValue(sortCombo.model, column, 0)
            if (idx >= 0) sortCombo.currentIndex = idx
        }
        section.applySort()
    }
    function sortArrowFor(column) {
        if (section.sortBy !== column) return ""
        return section.sortDir === "asc" ? "▲" : "▼"
    }

    // Populate the quick-load dropdown from `listAllPresets()` (every
    // country/pack under presets/ with a rules file). When the user pointed the
    // dropdown at a folder of their own, that folder is enumerated instead; a
    // folder with no rule sets in it falls back to the shipped list and says so
    // rather than leaving the user with an empty dropdown.
    function _loadBundledPresetList() {
        // Enumeration itself lives on the window (`root._ruleSetEnum`) because
        // the cold-start hydration needs the very same list: the set shown here
        // and the rules loaded below must never come from two separate walks of
        // the disk. Re-reading here is a deliberate cache drop — the folder may
        // have gained or lost sets since the last look.
        root.ruleSetCatalog.invalidateRuleSetCache()
        var e = root.ruleSetCatalog._ruleSetEnum()
        section._userPresetsActive = e.userOwned
        if (root.userPresetsDir !== "" && !e.userOwned) {
            root.statusLine = root.tr("status.user-presets-folder-empty",
                "No rule sets found in your folder — showing the sets that come with the app.")
        }
        var labels = []
        for (var i = 0; i < e.entries.length; i += 1) {
            labels.push(root.ruleSetCatalog.ruleSetLabelAt(i))
        }
        section._bundledPresets = e.entries
        section._bundledPresetLabels = labels
    }

    // Re-enumerate the dropdown and re-pick its entry. Shared by the initial
    // fill and by the folder-change handler so both paths agree.
    function _refreshBundledPresetSelection() {
        section._loadBundledPresetList()
        // Only a set the user actually picked or loaded is shown. Falling back
        // to a region default here made the row NAME a set nobody had loaded —
        // it read as "this is what is applied" while the rules on screen came
        // from somewhere else entirely.
        var pick = section._rememberedPresetIndex()
        if (pick < 0 || pick >= section._bundledPresetLabels.length) {
            bundledPresetCombo.currentIndex = -1
            bundledPresetCombo.displayText =
                root.tr("rules.bundled-preset.choose", "Choose a rule set...")
            return
        }
        bundledPresetCombo.currentIndex = pick
        bundledPresetCombo.displayText =
            section._presetDisplayName(section._bundledPresetLabels[pick])
    }

    /// A Menu keeps its style's default width and elides what does not fit;
    /// sized to its longest item, no action reads as "Reset to baseline ru…".
    function _fitMenuWidth(menu) {
        var labels = []
        for (var i = 0; i < menu.count; i += 1) {
            var item = menu.itemAt(i)
            if (item && item.text) labels.push(String(item.text))
        }
        menu.width = root.menuPopupWidth(labels)
    }

    /// What a set reads as in the dropdown. The label stays the remembered key;
    /// a shipped set's label is a folder slug (`ru_osnovnoy-i-zarubezh`), so it
    /// is shown through its locale name. The user's own sets show as named.
    function _presetDisplayName(label) {
        var raw = String(label || "")
        if (section._userPresetsActive || raw === "") return raw
        return root.tr("rules.bundled-preset.name." + raw.replace("_", "-"), raw)
    }

    // `<source>:<label>` for the entry at `index` — see `ruleSetSelectionKey`
    // on the window, which owns the format so the remembered pick means the
    // same thing to the dropdown and to the cold-start hydration.
    function _presetSelectionKey(index) {
        return root.ruleSetCatalog.ruleSetSelectionKey(index)
    }

    // Index of the remembered set within the CURRENT list, or -1 when nothing
    // is remembered, the remembered choice belongs to the other source, or the
    // set itself is gone (renamed / deleted folder) — each of which falls back
    // to the default pick rather than stranding the dropdown on a dead entry.
    function _rememberedPresetIndex() {
        return root.uiRevision >= 0 ? root.ruleSetCatalog.ruleSetRememberedIndex() : -1
    }

    // Persist the pick. App bookkeeping (listed in `_nonArmingPrefKeys`), so it
    // commits immediately instead of arming the footer Apply/Cancel, and is
    // flushed now — a kill before a graceful close would otherwise lose it.
    function _rememberPresetSelection(index) {
        var key = section._presetSelectionKey(index)
        if (key === "" || key === String(root.prefs.selectedPresetSet || "")) return
        root.updatePrefs({ selectedPresetSet: key })
        root.emitPrefs()
    }

    // The window's load, so this button and the empty-rules offer read the
    // same files and take the same import review.
    function _loadBundledPreset(index) {
        if (section._refuseWhenLocked()) return
        if (index < 0 || index >= section._bundledPresets.length) return
        root.ruleSetCatalog.loadRuleSetAt(index)
    }

    // "Update rules from file" re-reads the CURRENT source
    // files (lastLoadedPath*, falling back to the save binding lastSavedPath*
    // for prefs recorded before the display-only pair existed) and pushes them
    // through the existing import-review pipeline (dry-run → ReviewDiff →
    // ConfirmActivate). Re-reading a bundled preset is fine — it is a READ;
    // only writes are factory-guarded. Distinct from "Load rules list..."
    // (picks a NEW file).
    function _updateRulesFromCurrentFile() {
        if (section._refuseWhenLocked()) return
        // The loadable path, not the displayed one: re-reading works even when
        // the row is hidden because nothing is bound yet (it then re-reads the
        // set the dropdown points at, which is what "update from file" means
        // with no binding).
        var primAbs = String(root.rulesSourcePathFor("primary") || "")
        var secAbs = String(root.rulesSourcePathFor("secondary") || "")
        if (primAbs === "" && secAbs === "") {
            root.statusLine = root.tr("status.no-source-file-bound",
                "No source file is bound yet. Use “Load rules list...” first.")
            return
        }
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.readFileBytes !== "function") {
            root.statusLine = root.tr("status.bridge-unavailable", "Service bridge not connected.")
            return
        }
        var primB64 = primAbs ? String(nrrNativeBridge.readFileBytes(primAbs) || "") : ""
        var secB64 = secAbs ? String(nrrNativeBridge.readFileBytes(secAbs) || "") : ""
        if (!primB64 && !secB64) {
            root.statusLine = root.tr("status.import-read-failed",
                "Cannot read the rules file. See the logs for details.")
            return
        }
        if (typeof root.presetImportController.startBothRoutesPresetImportReviewFlow === "function") {
            root.presetImportController.startBothRoutesPresetImportReviewFlow(primB64, secB64, primAbs, secAbs)
        }
    }

    // The bold "Rules" heading was removed: the
    // section is already obvious from the active sidebar item, and it just
    // ate vertical space above the toolbar.
    // Source-file info. Shows the full path of the preset file(s) the current
    // rules are bound to, with a button to open the containing folder in
    // Explorer (handy for testing / locating presets).
    // The rules file behind `route` — resolved by the window's
    // `rulesSourcePathFor`, the same call the cold-start hydration makes, so
    // the path shown here is always the path that gets loaded. The
    // `uiRevision >= 0` term re-evaluates it on every prefs write (picking a
    // rule-set folder in Settings repoints this row without a restart).
    function _sourcePathFor(route) {
        return root.uiRevision >= 0
            ? String(root.rulesSourcePathFor(route) || "") : ""
    }

    // Administrator lock notice. Deliberately calm and explanatory rather than
    // an error: nothing failed, the section is managed. It sits above the
    // toolbar so the reason is visible before the greyed-out buttons are.
    Frame {
        Layout.fillWidth: true
        visible: section.rulesLocked
        padding: root.uiTheme.spacingSm
        background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
        ColumnLayout {
            anchors.fill: parent
            spacing: root.uiTheme.spacingXxs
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
                    text: root.managedPolicyRecoveryRequired ? root.managedPolicyRecoveryText : root.tr("rules.locked.banner-title",
                        "Rules are managed by your administrator")
                    color: root.textColor
                    font.bold: true
                    wrapMode: Text.WordWrap
                }
            }
            Label {
                Layout.fillWidth: true
                visible: !root.managedPolicyRecoveryRequired
                text: root.tr("rules.locked.banner-body",
                    "Changing rules is turned off on this computer. You can still view, search and save them to a file.")
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
            }
        }
    }

    // They are not in the table at all, so without this line nothing says that
    // part of the user's rules does nothing on this version.
    Label {
        Layout.fillWidth: true
        visible: root.serviceUnrecognizedRules > 0
        wrapMode: Text.WordWrap
        color: root.textColor
        text: root.uiRevision >= 0
            ? root.tr("rules.unrecognized-note",
                "Rules this version cannot read: {n}. They are kept in your rules and are not applied; a newer version of the app applies them.")
                .replace("{n}", String(root.serviceUnrecognizedRules))
            : ""
    }

    RowLayout {
        Layout.fillWidth: true
        spacing: root.uiTheme.spacingSm
        // Both bound rules files on ONE line, above the rules table. Each path
        // is elided (the file name end stays readable) and the FULL path is
        // available on hover, so the row never forces the section to scroll
        // horizontally no matter how deep the folders are.
        // It is deliberately NOT gated on the table
        // being populated: the binding is exactly what the user needs to see
        // while the table is still empty (service not up yet, rules about to
        // be hydrated from these very files).
        visible: section._sourcePathFor("primary") !== ""
            || section._sourcePathFor("secondary") !== ""
        Label {
            // Two claims, one row. "Source:" only where the user's own load or
            // save put the file on record; otherwise the row names the set the
            // quick-load points at, which is not where the rules on screen came
            // from (those come from the service).
            text: root.uiRevision >= 0
                ? (root.rulesSourceIsUserBound()
                    ? root.tr("rules.source.label", "Source:")
                    : root.tr("rules.source.set-label", "Rule set:"))
                : ""
            color: root.mutedTextColor
            verticalAlignment: Text.AlignVCenter
        }
        Repeater {
            model: [
                { route: "primary",   path: section._sourcePathFor("primary") },
                { route: "secondary", path: section._sourcePathFor("secondary") }
            ]
            // One group per route inside the same row. `fillWidth` on both
            // groups splits the leftover width evenly, so a long primary path
            // cannot squeeze the secondary one out of the line.
            delegate: RowLayout {
                visible: modelData.path !== ""
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                spacing: root.uiTheme.spacingXxs
                Label {
                    text: root.routeLabel(modelData.route) + ":"
                    color: root.mutedTextColor
                    verticalAlignment: Text.AlignVCenter
                }
                Label {
                    // Full path, not just the file name — two routes can point
                    // at same-named files in different folders. Elides on the
                    // LEFT so the file name stays readable when the path is
                    // too long for the window; the hover tooltip carries the
                    // untruncated path.
                    text: modelData.path
                    color: root.textColor
                    elide: Text.ElideLeft
                    // preferredWidth 0 + fillWidth: the label claims only the
                    // share of free width the layout hands it and shrinks to
                    // nothing on a narrow window instead of widening the row.
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    Layout.minimumWidth: 0
                    verticalAlignment: Text.AlignVCenter
                    ToolTip.visible: srcHover.hovered && modelData.path !== ""
                    ToolTip.text: modelData.path
                    ToolTip.delay: 300
                    HoverHandler { id: srcHover }
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("action.open-folder", "Open folder")
                    icon.source: root.uiIconSource("open-file")
                    // Fixed size: the button must never grow with the row, the
                    // free width belongs to the path label next to it.
                    Layout.fillWidth: false
                    Accessible.name: text
                    enabled: typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                        && typeof nrrNativeBridge.openContainingFolder === "function"
                    ToolTip.visible: hovered
                    ToolTip.text: root.tr("rules.source.open-folder-tooltip",
                        "Open the folder containing this rules file in Explorer.")
                    onClicked: {
                        if (typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                                && typeof nrrNativeBridge.openContainingFolder === "function") {
                            nrrNativeBridge.openContainingFolder(modelData.path)
                        }
                    }
                }
            }
        }
    }

    // Where the rules on screen stand, stated as the TWO independent facts
    // they are: not applied to the service, and not saved to the rules file.
    // They have different fixes and different consequences, so one merged
    // "unsaved" indicator could only ever be wrong about one of them.
    // Hidden entirely once neither is true and the service is reachable —
    // nothing to say when everything genuinely matches. "Check now" moved to
    // the sidebar's Rules submenu, so it no longer lives in this row.
    Item {
        Layout.fillWidth: true
        visible: root.rulesNotAppliedToService || root.rulesNotSavedToFile
            || !root.backendStatus || root.backendStatus.kind !== "connected"
        Layout.preferredHeight: rulesStateFlow.height
        Flow {
            id: rulesStateFlow
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            Label {
                text: (root.rulesNotAppliedToService || root.rulesNotSavedToFile)
                    ? root.tr("rules.state.pending-label", "Pending:")
                    : (!root.backendStatus || root.backendStatus.kind !== "connected")
                        ? root.tr("rules.state.unknown",
                            "Not verified — the service isn't reachable right now.")
                        : root.tr("rules.state.in-sync",
                            "The rules on screen are in use and saved in your rules file.")
                color: (root.rulesNotAppliedToService || root.rulesNotSavedToFile)
                    ? root.textColor : root.mutedTextColor
                // Padded to the button height so the row reads as one line; the
                // Flow top-aligns its children.
                topPadding: root.uiTheme.spacingXs
                bottomPadding: root.uiTheme.spacingXs
                verticalAlignment: Text.AlignVCenter
                Accessible.role: Accessible.StaticText
                Accessible.name: text
            }
            ThemedButton {
                theme: root.uiTheme
                visible: root.rulesNotAppliedToService
                text: root.tr("rules.state.not-applied", "Changes not applied yet")
                icon.source: root.uiIconSource("apply")
                enabled: !root.mutationsModel.hasInFlight && !section.rulesLocked
                Accessible.role: Accessible.Button
                Accessible.name: text
                ToolTip.visible: hovered && root.prefs.tooltipsEnabled
                ToolTip.text: root.tr("rules.state.not-applied-tooltip",
                    "The rules on screen differ from the ones in use now. Click to apply them.")
                onClicked: section._triggerReviewFlow()
            }
            ThemedButton {
                theme: root.uiTheme
                visible: root.rulesNotSavedToFile
                text: root.tr("status.bound-file-save", "Save to file")
                icon.source: root.uiIconSource("save")
                Accessible.role: Accessible.Button
                Accessible.name: text
                ToolTip.visible: hovered && root.prefs.tooltipsEnabled
                ToolTip.text: root.boundFilesController._boundFileChipTooltip()
                onClicked: root.boundFilesController._saveBoundFilesNow()
            }
        }
    }

    // Quick-load a bundled preset (country_pack):
    // selecting one fills both routes through the import-review flow. Hidden
    // when no bundled presets ship with the build.
    //
    // Grouped in a ColumnLayout so the
    // "import only active" toggle sits directly under the load row. The flag
    // must be fixed BEFORE "Load" (it is baked into the dry-run content hash
    // and must match at apply — see `_executePresetImportActivation`), so it
    // cannot live in the downstream review dialog; here it is right where the
    // load happens. Hides together with the preset row (no standalone clutter).
    ColumnLayout {
        Layout.fillWidth: true
        spacing: root.uiTheme.spacingXs
        // Visibility is a persisted preference
        // (`showBundledPresets`, default true). The "Hide" button below sets
        // it false; the "Show bundled presets" toggle in Settings re-enables it.
        visible: section._bundledPresetLabels.length > 0
            && root.prefs.showBundledPresets !== false

        RowLayout {
            Layout.fillWidth: true
            spacing: root.uiTheme.spacingSm
            Label {
                // The row serves two sources, so it names the one in use.
                text: root.uiRevision >= 0
                    ? (section._userPresetsActive
                        ? root.tr("rules.bundled-preset.user-label", "My rule set:")
                        : root.tr("rules.bundled-preset.label", "Ready-made set:"))
                    : ""
                color: root.textColor
                verticalAlignment: Text.AlignVCenter
                height: bundledPresetCombo.height
            }
            ThemedComboBox {
                id: bundledPresetCombo
                accessibleLabel: root.uiRevision >= 0
                    ? (section._userPresetsActive
                        ? root.tr("rules.bundled-preset.user-label", "My rule set:")
                        : root.tr("rules.bundled-preset.label", "Ready-made set:"))
                    : ""
                theme: root.uiTheme
                Layout.fillWidth: true
                Layout.maximumWidth: 380
                model: section._bundledPresetLabels
                labelResolver: function(item) { return section._presetDisplayName(item) }
                currentIndex: 0
                popup.width: root.comboPopupWidth(bundledPresetCombo, model, "",
                    function(item) { return section._presetDisplayName(item) })
                Component.onCompleted: {
                    // Fills the list and restores the user's own pick. Only
                    // when there is none does a default apply: the system
                    // language/region for the shipped sets, the first entry for
                    // a user folder (the locale heuristic says nothing about
                    // sets the user shaped themselves).
                    section._presetRowReady = true
                    section._refreshBundledPresetSelection()
                }
                onActivated: {
                    bundledPresetCombo.displayText = section._presetDisplayName(model[currentIndex])
                    section._rememberPresetSelection(currentIndex)
                }
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.bundled-preset.load", "Load")
                icon.source: root.uiIconSource("load-list")
                // Nothing picked yet is a real state now, and "Load" with no
                // set behind it would either do nothing or guess.
                enabled: bundledPresetCombo.currentIndex >= 0
                    && section._bundledPresetLabels.length > 0
                    && !section.rulesLocked
                onClicked: section._loadBundledPreset(bundledPresetCombo.currentIndex)
            }
            // Hide the preset row (persists via the
            // `showBundledPresets` preference; re-enable from Settings → General).
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.bundled-preset.hide", "Hide")
                ToolTip.visible: hovered
                ToolTip.text: root.tr("rules.bundled-preset.hide-tooltip",
                    "Hide the ready-made sets row. You can bring it back in Settings.")
                onClicked: {
                    if (typeof root.updatePrefs === "function") {
                        root.updatePrefs({ showBundledPresets: false })
                    }
                    root.statusLine = root.tr("status.presets-hidden",
                        "Ready-made sets are hidden. Bring them back in Settings → Rules and settings files.")
                }
            }
        }

        // The dropdown falls back to the sets shipped with the app when the
        // chosen folder holds none. That fallback used to be announced only by
        // a status line that scrolls away, leaving the row silently claiming to
        // list the user's own sets. This says so for as long as it is true.
        Label {
            Layout.fillWidth: true
            visible: root.uiRevision >= 0
                ? (String(root.prefs.userPresetsDir || "") !== ""
                    && !section._userPresetsActive)
                : false
            wrapMode: Text.WordWrap
            color: root.mutedTextColor
            font.pixelSize: root.uiTheme.baseFontSizePx - 1
            text: root.uiRevision >= 0
                ? root.tr("rules.bundled-preset.folder-empty-hint",
                    "Your presets folder is empty — showing bundled sets")
                : ""
        }
    }

    // The "import only active rules" toggle is no
    // longer shown here: an always-visible checkbox under the bundled-preset
    // row stole vertical space from the rules table. The bundled-preset load
    // now follows the persisted default in Settings → General
    // (`importOnlyActiveSession` binds to `prefs.importOnlyActive`); the
    // per-import override still lives in the Load-rule-list window
    // (Main.qml `loadListWindow`), where the flag must be fixed before dry-run.

    // Action buttons in an adaptive GridLayout. The number of columns is
    // recomputed from the available width: 6 in one row when wide, 3+3 at
    // medium widths, 2+2+2 or 1-per-row when very narrow. Each button has
    // `Layout.fillWidth: true` so they stretch equally to fill the row —
    // this avoids one long button (e.g. "Update rules from file") sitting
    // alone on a second line while shorter buttons hog the first.
    GridLayout {
        Layout.fillWidth: true
        columnSpacing: root.uiTheme.spacingSm
        rowSpacing: root.uiTheme.spacingSm
        columns: width >= 1100 ? 4 : width >= 720 ? 3 : width >= 480 ? 2 : 1

        ThemedButton {
            theme: root.uiTheme
            Layout.fillWidth: true
            text: root.tr("action.add", "Add")
            icon.source: root.uiIconSource("add")
            enabled: !section.rulesLocked
            onClicked: { root.editingRule = -1; root.ruleDialog.resetForEdit(); root.ruleDialog.open() }
        }
        ThemedButton {
            theme: root.uiTheme
            Layout.fillWidth: true
            text: root.tr("action.edit", "Edit")
            icon.source: root.uiIconSource("edit")
            enabled: root.selectedRule >= 0 && !section.rulesLocked
            onClicked: { root.editingRule = root.selectedRule; root.ruleDialog.resetForEdit(); root.ruleDialog.open() }
        }
        ThemedButton {
            property string searchTargetId: "action.rules-traffic"
            theme: root.uiTheme
            Layout.fillWidth: true
            // The question "why did this go out the wrong way" is asked over
            // the rule table; the answer lives in the connection trace.
            text: root.tr("rules.action.where-traffic-goes", "Where traffic is going")
            icon.source: root.uiIconSource("diagnostics")
            ToolTip.visible: hovered && root.prefs.tooltipsEnabled
            ToolTip.text: root.tr("rules.action.where-traffic-goes-tooltip",
                "Opens the connection trace: which application reached which destination, and over which connection it actually left.")
            Accessible.role: Accessible.Button
            Accessible.name: text
            Accessible.description: ToolTip.text
            // Through the unsaved-changes guard: the rule table is often
            // dirty, and assigning the section directly would skip the ask.
            onClicked: root.requestSectionChange("conn-trace")
        }
        ThemedButton {
            theme: root.uiTheme
            Layout.fillWidth: true
            text: root.tr("action.delete", "Delete")
            icon.source: root.uiIconSource("delete")
            enabled: root.selectedRule >= 0 && !section.rulesLocked
            onClicked: singleDeleteConfirm.open()
        }
        ThemedButton {
            property string searchTargetId: "action.rules-primary-probe"
            theme: root.uiTheme
            Layout.fillWidth: true
            text: section.mainRouteCheckBusy
                ? root.tr("rules.suggestions.inbox.action-check-main-route-busy", "Checking...")
                : root.tr("rules.main-route.action-check", "Check the main connection")
            icon.source: root.uiIconSource("refresh-dot")
            enabled: !section.mainRouteCheckBusy && root.rulesModel.count > 0
            ToolTip.visible: hovered && root.prefs.tooltipsEnabled
            ToolTip.text: root.tr("rules.main-route.action-check-tooltip",
                "Tries to reach the addresses of your additional-connection rules over the main connection, and shows the result in the Main connection column. Answering there does not mean the site works there — a rule may still be earning its place.")
            Accessible.role: Accessible.Button
            Accessible.name: text
            Accessible.description: ToolTip.text
            onClicked: section._checkMainRoute()
        }
        ThemedButton {
            theme: root.uiTheme
            Layout.fillWidth: true
            visible: root.automaticRuleCleanupAvailable
                ? root.rulesOverlapActionableCount > 0 && !section.rulesLocked
                : root.rulesOverlapPairs.length > 0
            text: root.automaticRuleCleanupAvailable
                ? root.tr("rules.action.clean-overlaps", "Remove covered rules ({n})")
                .replace("{n}", String(root.rulesOverlapActionableCount))
                : root.tr("dialog.rules-overlap.review", "Review covered rules")
            icon.source: root.automaticRuleCleanupAvailable ? root.uiIconSource("delete") : ""
            ToolTip.visible: hovered && root.prefs.tooltipsEnabled
            ToolTip.text: root.automaticRuleCleanupAvailable ? root.tr("rules.action.clean-overlaps-tooltip",
                "Some rules name a host one of your wildcard rules already covers. Review them and drop the spare ones.")
                : root.tr("dialog.rules-overlap.unavailable", "Automatic cleanup is temporarily unavailable because removing a covered rule can change traffic routing.")
            Accessible.role: Accessible.Button
            Accessible.name: text
            Accessible.description: ToolTip.text
            onClicked: {
                // Re-read before showing: the table may have changed since the
                // count was last computed.
                root.refreshRulesOverlaps()
                root.rulesOverlapCleanupDialog.rulesSection = section
                root.rulesOverlapCleanupDialog.open()
            }
        }
        ThemedButton {
            property string searchTargetId: "action.rules-apply-review"
            theme: root.uiTheme
            Layout.fillWidth: true
            text: root.tr("rules.action.save-and-review", "Apply…")
            icon.source: root.uiIconSource("apply")
            enabled: !root.mutationsModel.hasInFlight && !section.rulesLocked
            ToolTip.visible: hovered && !enabled
            ToolTip.text: section.rulesLocked
                ? (root.managedPolicyRecoveryRequired ? root.managedPolicyRecoveryText : root.tr("rules.locked.banner-body",
                    "Changing rules is turned off on this computer. You can still view, search and save them to a file."))
                : root.tr(
                    "mutations.in-progress-tooltip",
                    "Another operation is in progress. Wait for it to finish.")
            onClicked: section._triggerReviewFlow()
        }
        // "Show rules the service is
        // applying". Pulls the active revision's rules from the service
        // (`rules.list`, a read op — works for non-admin) and rebinds the
        // table so the user can see exactly what is being enforced,
        // independent of any local edits or file binding. Guarded by a
        // confirm when there are unsaved local edits.
        ThemedButton {
            id: exportToFileButton
            property string searchTargetId: "action.rules-save"
            theme: root.uiTheme
            Layout.fillWidth: true
            text: root.tr("rules.action.save-rules", "Save rules...")
            icon.source: root.uiIconSource("save")
            onClicked: exportRouteMenu.popup()
            // A rule table is BOTH routes; saving one of them leaves the other
            // behind, which is how a "saved" set came back missing half its
            // rules. The whole set is therefore the first, plainly-named
            // option, and a single route stays available but says so.
            Menu {
                id: exportRouteMenu
                onAboutToShow: section._fitMenuWidth(exportRouteMenu)
                MenuItem {
                    text: root.tr("rules.action.save-as-set",
                        "Save as a set (both connections)…")
                    onTriggered: root.boundFilesController.exportCurrentRulesInteractive(null)
                }
                MenuItem {
                    text: root.tr("rules.action.export-source-primary",
                        "Export only the main connection's rules to a file...")
                    onTriggered: section._openExportFor("primary")
                }
                MenuItem {
                    text: root.tr("rules.action.export-source-secondary",
                        "Export only the additional connection's rules to a file...")
                    onTriggered: section._openExportFor("secondary")
                }
            }
        }
        // Everything that is not day-to-day. Thirteen equally-weighted buttons
        // above the table pushed the rules themselves into a strip a few rows
        // tall; the ones a user touches while WORKING stay out here, the rest
        // live one click away.
        ThemedButton {
            id: rulesMoreButton
            property string searchTargetId: "action.rules-more"
            theme: root.uiTheme
            Layout.fillWidth: true
            text: root.tr("rules.action.more", "More...")
            icon.source: root.uiIconSource("settings")
            onClicked: rulesMoreMenu.popup()
            Menu {
                id: rulesMoreMenu
                onAboutToShow: section._fitMenuWidth(rulesMoreMenu)
                MenuItem {
                    text: root.tr("action.load-rule-list", "Load rules list...")
                    enabled: !section.rulesLocked
                    onTriggered: root.openLoadRuleListWindow()
                }
                MenuItem {
                    text: root.tr("action.update-rules-from-file", "Update rules from file")
                    enabled: !section.rulesLocked
                    onTriggered: section._updateRulesFromCurrentFile()
                }
                MenuItem {
                    text: root.tr("rules.action.show-service-rules",
                        "Show service rules")
                    enabled: !root.mutationsModel.hasInFlight
                    onTriggered: {
                        if (typeof root.reloadActiveRulesFromService === "function") {
                            root.reloadActiveRulesFromService()
                        }
                    }
                }
                MenuItem {
                    text: root.tr("rules.action.reset-to-baseline", "Reset to baseline rules")
                    enabled: !root.mutationsModel.hasInFlight && !section.rulesLocked
                    onTriggered: {
                        if (typeof root.reviewFlowController.startResetToBaselineFlow === "function") {
                            root.reviewFlowController.startResetToBaselineFlow()
                        }
                    }
                }
                MenuItem {
                    text: root.tr("rules.action.set-baseline", "Save as baseline (admin)")
                    enabled: !root.mutationsModel.hasInFlight
                    onTriggered: section._triggerBaselineReviewFlow()
                }
                MenuItem {
                    text: root.tr("rules.action.load-demo-rules", "Load example rules…")
                    enabled: !root.mutationsModel.hasInFlight && !section.rulesLocked
                    onTriggered: {
                        if (typeof root.loadDemoRules === "function") {
                            root.loadDemoRules()
                        }
                    }
                }
                MenuItem {
                    text: root.tr("rules.action.clear-all", "Clear all rules...")
                    enabled: !root.mutationsModel.hasInFlight && !section.rulesLocked
                        && root.rulesModel && root.rulesModel.count > 0
                    onTriggered: clearAllRulesConfirm.open()
                }
            }
        }
    }

    // Bulk-ops bar. Renders only while the
    // user has at least one rule selected via the per-row checkboxes.
    // Mirrors the GMail/GitHub "selection mode" pattern: appears above
    // the table, lists the count, and exposes the available operations
    // (Enable / Disable / Move to route / Delete). Esc clears.
    Frame {
        id: bulkOpsBar
        Layout.fillWidth: true
        padding: root.uiTheme.spacingSm
        visible: section.selectedCount > 0
        background: Rectangle {
            color: root.uiTheme.colorSelection
            opacity: 0.6
            border.width: root.uiTheme.borderWidth
            border.color: root.uiTheme.colorAccent
            radius: root.uiTheme.radiusSm
        }
        RowLayout {
            anchors.fill: parent
            spacing: root.uiTheme.spacingMd
            Label {
                text: root.tr("rules.bulk.selected-count",
                    "{n} rule(s) selected")
                        .replace("{n}", String(section.selectedCount))
                color: root.textColor
                font.bold: true
                verticalAlignment: Text.AlignVCenter
            }
            Item { Layout.fillWidth: true }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.bulk.enable",
                    "Enable")
                enabled: !section.rulesLocked
                onClicked: section._bulkSetEnabledSelected(true)
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.bulk.disable",
                    "Disable")
                enabled: !section.rulesLocked
                onClicked: section._bulkSetEnabledSelected(false)
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.bulk.move-to-route",
                    "Change connection")
                enabled: !section.rulesLocked
                onClicked: bulkMoveRouteMenu.popup()
                Menu {
                    id: bulkMoveRouteMenu
                    onAboutToShow: section._fitMenuWidth(bulkMoveRouteMenu)
                    MenuItem {
                        text: root.routeLabel("primary")
                        onTriggered: section._bulkMoveSelectedToRoute("primary")
                    }
                    MenuItem {
                        text: root.routeChoiceLabel("secondary")
                        onTriggered: section._bulkMoveSelectedToRoute("secondary")
                    }
                    MenuItem {
                        text: root.uiRevision >= 0 ? root.tr("rules.route.deny", "Deny") : ""
                        Accessible.name: root.uiRevision >= 0
                            ? root.tr("rules.route.deny-description",
                                "Deny — never send through any connection")
                            : ""
                        onTriggered: section._bulkMoveSelectedToRoute("block")
                    }
                }
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.bulk.delete",
                    "Delete...")
                enabled: !section.rulesLocked
                onClicked: bulkDeleteConfirm.open()
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.bulk.clear-selection",
                    "Clear (Esc)")
                onClicked: section._clearSelection()
            }
        }
    }

    // Confirmation modal for bulk delete. The user explicitly opted into
    // multi-row deletion via the checkboxes, but the action is still
    // destructive and irreversible, so we surface a Cancel/Delete prompt
    // with the count baked into the body text.
    Dialog {
        id: bulkDeleteConfirm
        title: root.tr("rules.bulk.delete-title",
            "Delete selected rules?")
        modal: true
        standardButtons: Dialog.NoButton
        x: (parent && parent.width) ? (parent.width - width) / 2 : 0
        y: (parent && parent.height) ? (parent.height - height) / 2 : 0
        width: 480
        contentItem: ColumnLayout {
            spacing: root.uiTheme.spacingMd
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 440
                wrapMode: Text.WordWrap
                color: root.textColor
                text: root.tr("rules.bulk.delete-body",
                    "{n} rule(s) will be removed. Press Apply to put the change into effect.")
                        .replace("{n}", String(section.selectedCount))
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("action.cancel", "Cancel")
                    onClicked: bulkDeleteConfirm.close()
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("rules.bulk.delete-confirm",
                        "Delete")
                    onClicked: {
                        bulkDeleteConfirm.close()
                        section._bulkDeleteSelected()
                    }
                }
            }
        }
    }

    // Confirmation modal for the single-row toolbar Delete. Per user
    // request: every delete (single or bulk) must surface a
    // confirmation step so the rule can't disappear from a mis-click.
    Dialog {
        id: singleDeleteConfirm
        title: root.tr("rules.action.delete-single-title",
            "Delete this rule?")
        modal: true
        standardButtons: Dialog.NoButton
        x: (parent && parent.width) ? (parent.width - width) / 2 : 0
        y: (parent && parent.height) ? (parent.height - height) / 2 : 0
        width: 440
        contentItem: ColumnLayout {
            spacing: root.uiTheme.spacingMd
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 400
                wrapMode: Text.WordWrap
                color: root.textColor
                text: {
                    if (root.selectedRule < 0 || !root.rulesModel) return ""
                    var row = root.rulesModel.get(root.selectedRule)
                    if (!row) return ""
                    return root.tr("rules.action.delete-single-body",
                        "Rule {id} ({value}) will be removed. Press Apply to put the change into effect.")
                            .replace("{id}", String(row.id || ""))
                            .replace("{value}", Pure.displayText(row.matchValue))
                }
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("action.cancel", "Cancel")
                    onClicked: singleDeleteConfirm.close()
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("rules.action.delete-confirm", "Delete")
                    onClicked: {
                        singleDeleteConfirm.close()
                        // Only the rule the question named, never whatever
                        // row now stands at its old place.
                        if (root.selectedRule >= 0
                                && section._ruleKeyAt(root.selectedRule) === root.selectedRuleKey) {
                            root.rulesModel.remove(root.selectedRule)
                            root.selectedRule = -1
                            root.statusLine = root.tr(
                                "status.rule-removed", "Rule removed")
                            if (typeof root.setUnsavedChanges === "function") {
                                root._recomputeRulesDirty()
                            }
                        }
                    }
                }
            }
        }
    }

    // Esc → clear the bulk-selection. Standard convention for selection
    // modes; the shortcut activates only when the section has focus AND
    // the selection is non-empty, so it doesn't fight with other Esc
    // handlers in the app.
    Shortcut {
        sequence: "Esc"
        enabled: section.selectedCount > 0
        onActivated: section._clearSelection()
    }

    // Confirmation modal for the destructive
    // "Clear all rules" action. Two-button (Cancel / Confirm) with a
    // danger-coloured confirm so the user can't blow away their rule
    // set with a single mis-click.
    Dialog {
        id: clearAllRulesConfirm
        title: root.tr("rules.action.clear-all-title", "Clear all rules?")
        modal: true
        standardButtons: Dialog.NoButton
        x: (parent && parent.width) ? (parent.width - width) / 2 : 0
        y: (parent && parent.height) ? (parent.height - height) / 2 : 0
        width: 480

        contentItem: ColumnLayout {
            spacing: root.uiTheme.spacingMd
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 440
                wrapMode: Text.WordWrap
                color: root.textColor
                text: root.tr("rules.action.clear-all-body",
                    "All rules will be removed. All traffic will go as usual, without NetRuleRouter. This cannot be undone.")
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("action.cancel", "Cancel")
                    onClicked: clearAllRulesConfirm.close()
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("rules.action.clear-all-confirm", "Clear all rules")
                    onClicked: {
                        clearAllRulesConfirm.close()
                        section._clearAllRules()
                    }
                }
            }
        }
    }

    // ── Preset import/export FileDialog instances ──
    // Two separate dialogs so we can stash the target route on the
    // instance (`pendingTargetRoute`) without contending with the
    // open-vs-save mode flag. `currentFile`/`folder` reset on each
    // open() so the user picks fresh each time.

    FileDialog {
        id: importFileDialog
        fileMode: FileDialog.OpenFile
        // Open where the user keeps their rule sets, when they chose a folder.
        title: root.tr("rules.dialog.import-title", "Choose a rules file")
        nameFilters: [
            root.tr("rules.dialog.preset-filter", "Rules files (*.txt)"),
            root.tr("rules.dialog.all-filter", "All files (*)")
        ]
        property string pendingTargetRoute: ""
        onAccepted: section._handleImportFileChosen(
            pendingTargetRoute, _localPathFromUrl(selectedFile))
    }

    FileDialog {
        id: exportFileDialog
        fileMode: FileDialog.SaveFile
        title: root.tr("rules.dialog.export-title", "Save rules as…")
        nameFilters: [
            root.tr("rules.dialog.preset-filter", "Rules files (*.txt)"),
            root.tr("rules.dialog.all-filter", "All files (*)")
        ]
        defaultSuffix: "txt"
        property string pendingSourceRoute: ""
        // Native FileDialog has no accessory-widget
        // slot, so we hand the chosen path to `ExportOptionsDialog`
        // which surfaces the "include comments" toggle before the
        // actual write. Two-step UX; saves us from rolling a custom
        // file picker that wouldn't match the OS standards.
        onAccepted: {
            exportOptionsDialog.pendingRoute = pendingSourceRoute
            exportOptionsDialog.pendingPath = _localPathFromUrl(selectedFile)
            // Seed from the persisted default
            // (survives restarts) rather than the session-only var.
            exportOptionsDialog.includeComments = section.lastExportIncludeComments
            exportOptionsDialog.open()
        }
    }

    /// Last-mile "include comments" toggle applied
    /// AFTER the FileDialog. Part B promotes this to a persisted
    /// preference (`prefs.exportIncludeComments`, default ON): the var
    /// tracks the pref so successive exports default to the user's
    /// prior pick across restarts.
    property bool lastExportIncludeComments: root.prefs.exportIncludeComments !== false

    ExportOptionsDialog {
        id: exportOptionsDialog
        ownerRoot: root
        property string pendingRoute: ""
        property string pendingPath: ""
        onConfirmed: function(includeComments) {
            section.lastExportIncludeComments = !!includeComments
            // Persist the choice so the next launch defaults to it.
            root.updatePrefs({ exportIncludeComments: !!includeComments })
            section._handleExportPathChosen(
                pendingRoute, pendingPath, !!includeComments)
        }
        onCancelled: { /* no-op — user backed out before write */ }
    }

    function _localPathFromUrl(urlValue) {
        return Pure.localPathFromFileUrl(urlValue)
    }

    function _openImportFor(route) {
        if (section._refuseWhenLocked()) return
        importFileDialog.pendingTargetRoute = route
        root.openRulesDialog(importFileDialog)
    }

    function _openExportFor(route) {
        exportFileDialog.pendingSourceRoute = route
        root.openRulesDialog(exportFileDialog)
    }

    function _handleImportFileChosen(route, path) {
        if (section._refuseWhenLocked()) return
        // 1. Read file bytes via bridge (base64-wrapped).
        if (typeof nrrNativeBridge === "undefined"
                || !nrrNativeBridge
                || typeof nrrNativeBridge.readFileBytes !== "function") {
            root.statusLine = root.tr(
                "status.bridge-unavailable",
                "Service bridge not connected.")
            return
        }
        var b64 = nrrNativeBridge.readFileBytes(path)
        if (!b64 || b64.length === 0) {
            root.statusLine = root.tr(
                "status.import-read-failed",
                "Cannot read the rules file. See the logs for details.")
            return
        }
        // 2. Kick off the review flow with bytes attached.
        if (typeof root.presetImportController.startPresetImportReviewFlow === "function") {
            root.presetImportController.startPresetImportReviewFlow(route, b64, path)
        } else {
            console.log("RulesSection: startPresetImportReviewFlow unavailable on root")
        }
        // Offer this folder as the rule-set folder — once, and only while
        // none is configured.
        root.suggestRulesFolder(path)
    }

    // The canonical-txt writer lives in `lib/rules.js`
    // (`Rules.buildCanonicalRulesText`) — one generator for the export picker
    // and for every "save the rules to their file" path, so all of them work
    // with the service stopped. The write itself, including the "this is one
    // of the app's own sets" warning and the route<->file rebinding, belongs
    // to BoundFilesController.
    function _handleExportPathChosen(route, path, includeComments) {
        root.boundFilesController.exportRouteToPath(
            route, path, (includeComments === undefined) ? true : !!includeComments)
    }

    // ── Build canonical rules-json wire shape from
    //    the local rulesModel and kick off the review flow.
    //
    // The wire payload is `CanonicalRulesJsonV1`-shaped:
    // `{ "schema-version": 1, "primary": [RuleDto...], "secondary": [...] }`.
    // Each `RuleDto` carries either `address-match` or `app-match`; the row
    // mapping is `Rules.ruleRowToWireDto`.
    //
    // Application rule details (include-child-processes flag, exact
    // vs glob) aren't in `rulesModel` today — defaults to `exact`
    // + `include-child-processes: false`. Tracked as B.7 landmine.
    //
    // The content-hash field on the wire isn't computed
    // canonically in the GUI (no SHA-256 primitive in plain QML).
    // We pass a Date-based placeholder; the dry-run path doesn't
    // strictly validate it, and the coordinator's idempotency
    // dedup just won't fire — semantically harmless for review,
    // production-correct canonicalization waits for a bridge
    // method (separate B.x slice).
    // The window's builder: it owns the ACE encoder (the C++ bridge), and it
    // reports a row the serializer refuses and answers "".
    function _buildRulesJson() {
        return root._buildRulesJsonFromModel()
    }

    // Toggle one rule's enabled flag. Called from the
    // per-row CheckBox in the table delegate. Bumping `enabled` via
    // setProperty (rather than building a new row dict) keeps the
    // delegate's bindings live so the CheckBox state updates without
    // a model-reset flicker.
    function _setRuleEnabled(rowIndex, enabled) {
        if (section._refuseWhenLocked()) return
        if (!root.rulesModel) return
        if (rowIndex < 0 || rowIndex >= root.rulesModel.count) return
        root.rulesModel.setProperty(rowIndex, "enabled", !!enabled)
        if (typeof root.setUnsavedChanges === "function") {
            root._recomputeRulesDirty()
        }
    }

    // Header bulk-toggle. Walks every row that passes
    // the current filter (so hidden-by-filter rows are untouched) and
    // flips them to the OPPOSITE of the majority state — if most
    // visible rules are enabled, this disables them; vice-versa.
    // Single-click on the header label triggers it.
    function _bulkToggleEnabled() {
        if (section._refuseWhenLocked()) return
        if (!root.rulesModel) return
        var visibleIndices = []
        var enabledCount = 0
        for (var i = 0; i < root.rulesModel.count; i += 1) {
            var row = root.rulesModel.get(i)
            if (!section.passesFilter(row)) continue
            visibleIndices.push(i)
            if (row.enabled) enabledCount += 1
        }
        if (visibleIndices.length === 0) return
        var targetState = enabledCount < visibleIndices.length  // any disabled → enable all; all enabled → disable all
        for (var j = 0; j < visibleIndices.length; j += 1) {
            root.rulesModel.setProperty(visibleIndices[j], "enabled", targetState)
        }
        section.scheduleRebuild()
        if (typeof root.setUnsavedChanges === "function") {
            root._recomputeRulesDirty()
        }
        root.statusLine = targetState
            ? root.tr("status.rules-bulk-enabled",
                "{n} rule(s) enabled.").replace("{n}", String(visibleIndices.length))
            : root.tr("status.rules-bulk-disabled",
                "{n} rule(s) disabled.").replace("{n}", String(visibleIndices.length))
    }

    // Destructive "Clear all rules" action. Removes
    // every row from rulesModel locally. When the service IPC is
    // reachable, immediately kicks off the review flow with an
    // empty rule set so the service activates a clean revision; user
    // still confirms in ReviewDiffDialog → ConfirmActivateDialog
    // (risk-scoring will likely flag this as Critical, which is
    // intentional — emptying the rule set is a deliberate gesture
    // and the user already passed our local Clear-all confirmation).
    // When offline, marks dirty so the next Save & review pushes
    // the empty state.
    function _clearAllRules() {
        if (section._refuseWhenLocked()) return
        if (!root.rulesModel) return
        Pure.clearModel(root.rulesModel)
        if (typeof root.setUnsavedChanges === "function") {
            root._recomputeRulesDirty()
        }
        // Wiping every rule also drops the
        // file-binding: the "Source: primary/secondary <file>" indicator
        // must not keep pointing at files whose content no longer matches
        // the (now empty) table. Clear the persisted source paths so the
        // indicator row hides until the user imports/saves again.
        if (typeof root.commitPrefs === "function") {
            root.commitPrefs({ lastSavedPathPrimary: "", lastSavedPathSecondary: "",
                               lastLoadedPathPrimary: "", lastLoadedPathSecondary: "" })
        }
        root.statusLine = root.tr("status.rules-cleared",
            "All rules cleared from the app.")
        // Service-connected: drive straight into the review pipeline
        // so the user has one click left (Confirm) to push the empty
        // set to the service. Offline: stop here — user can push
        // manually via Save & review once the service starts.
        var backendKind = String(root.backendStatus
            ? root.backendStatus.kind || "" : "")
        if (root.bridgeAvailable && backendKind === "connected") {
            section._triggerReviewFlow()
        }
    }

    function _triggerReviewFlow() {
        if (section._refuseWhenLocked()) return
        var rulesJson = _buildRulesJson()
        if (!rulesJson) return
        // Real SHA-256 of the rules-json bytes via
        // bridge primitive (replaces the legacy `client-stub-…`
        // placeholder). Deterministic for our build path because
        // `_buildRulesJson` emits keys in a fixed insertion order;
        // server-side canonical hash may differ (see bridge
        // `sha256Hex` doc-comment) but mismatch only degrades
        // idempotency dedup, not correctness. Falls back to the
        // legacy stub when the bridge isn't wired (preview / Tray).
        var contentHash
        if (typeof nrrNativeBridge !== "undefined"
                && nrrNativeBridge
                && typeof nrrNativeBridge.sha256Hex === "function") {
            contentHash = nrrNativeBridge.sha256Hex(rulesJson)
        } else {
            contentHash = "client-stub-" + String(Date.now())
        }
        // Gate before the standard review flow when
        // the backend isn't connected. The host opens
        // `ServiceNotRunningDialog`; on Start/Install it arms a 10 s
        // wait timer and resumes via `_pendingReviewAfterConnect`,
        // on "Work without service" it parks the payload in sidecar.
        var backendKind = String(root.backendStatus
            ? root.backendStatus.kind || "" : "")
        if (backendKind !== "connected"
                && typeof root.startOfflineApplyFlow === "function") {
            root.startOfflineApplyFlow(rulesJson, contentHash)
            return
        }
        if (typeof root.reviewFlowController.startRulesReviewFlow === "function") {
            root.reviewFlowController.startRulesReviewFlow(
                rulesJson, contentHash, false, "rules-save")
        } else {
            console.log("RulesSection: startRulesReviewFlow unavailable on root")
        }
    }

    // Admin "set baseline": commit the CURRENT table as the
    // shared baseline (the default every OS-user falls back to). Routes as
    // an elevated `mutation-request` (the session broker relays the UAC).
    // Needs the service connected + elevation; no offline-park path (baseline
    // is service-global, not a per-user parked changeset).
    function _triggerBaselineReviewFlow() {
        var rulesJson = _buildRulesJson()
        if (!rulesJson) return
        var contentHash
        if (typeof nrrNativeBridge !== "undefined"
                && nrrNativeBridge
                && typeof nrrNativeBridge.sha256Hex === "function") {
            contentHash = nrrNativeBridge.sha256Hex(rulesJson)
        } else {
            contentHash = "client-stub-" + String(Date.now())
        }
        var backendKind = String(root.backendStatus
            ? root.backendStatus.kind || "" : "")
        if (backendKind !== "connected") {
            root.statusLine = root.tr("status.baseline-needs-service",
                "Connect to the service to edit the baseline rules.")
            return
        }
        if (typeof root.reviewFlowController.startRulesReviewFlow === "function") {
            root.reviewFlowController.startRulesReviewFlow(
                rulesJson, contentHash, true /* adminBaseline */, "set-baseline")
        }
    }

    // Rules the service would refuse. The table paints them red one by one,
    // which only helps a reader already looking at the right row — after an
    // import of several hundred rules the bad ones are usually off screen. The
    // button is the answer to "which ones": it drives the filter that already
    // exists, rather than adding a second way to find them.
    RowLayout {
        Layout.fillWidth: true
        visible: section.invalidRuleCount > 0
        spacing: root.uiTheme.spacingSm
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            wrapMode: Text.Wrap
            color: root.uiTheme.colorDanger
            text: root.tr("rules.invalid-count",
                    "{n} rule(s) will not be applied: the value is not valid.")
                .replace("{n}", String(section.invalidRuleCount))
            Accessible.role: Accessible.StaticText
            Accessible.name: text
        }
        ThemedButton {
            theme: root.uiTheme
            visible: section.filterEnabled !== "with-errors"
            text: root.tr("rules.invalid-count-show", "Show them")
            onClicked: section.filterEnabled = "with-errors"
            Accessible.role: Accessible.Button
            Accessible.name: text
        }
    }

    // Values written as another type's, an import's usual slip: what moving
    // them would do, and one click that does it. The program never moves
    // them on its own; each row also offers its own move, and leaving them
    // keeps them as they are.
    RowLayout {
        Layout.fillWidth: true
        visible: section.misplacedRules.length > 0
        spacing: root.uiTheme.spacingSm
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            wrapMode: Text.Wrap
            textFormat: Text.PlainText
            color: root.uiTheme.colorDanger
            text: root.uiRevision >= 0
                ? root.tr("rules.move-to-type.count",
                        "{n} rule(s) are not in their section: {rules}")
                    .replace("{n}", String(section.misplacedRules.length))
                    .replace("{rules}", Pure.listSummary(section.misplacedRules,
                        root.tr("status.app-unresolved-more", "+{n} more")))
                : ""
            Accessible.role: Accessible.StaticText
            Accessible.name: text
        }
        ThemedButton {
            theme: root.uiTheme
            Layout.fillWidth: false
            text: root.uiRevision >= 0 ? root.tr("rules.move-to-type.move-all", "Move all") : ""
            ToolTip.visible: hovered
            ToolTip.delay: 400
            ToolTip.text: root.uiRevision >= 0
                ? root.tr("rules.move-to-type.move-all-tooltip",
                    "Give each of these rules the type its value is. Nothing else changes.")
                : ""
            onClicked: root.moveMisplacedRules()
            Accessible.role: Accessible.Button
            Accessible.name: text
            Accessible.description: ToolTip.text
        }
    }

    // Search row: live filtering + explicit Search button + leading magnifier
    // icon. Pulled out of the filter bar because the user explicitly asked
    // for a full-width search field that does not share its row with combo
    // boxes.
    RowLayout {
        Layout.fillWidth: true
        spacing: root.uiTheme.spacingSm
        Image {
            Layout.preferredWidth: 18
            Layout.preferredHeight: 18
            Layout.alignment: Qt.AlignVCenter
            source: root.uiIconSource("search")
            sourceSize.width: 18
            sourceSize.height: 18
            fillMode: Image.PreserveAspectFit
            asynchronous: true
        }
        ThemedTextField {
            accessibleLabel: root.uiRevision >= 0 ? root.tr("action.search", "Search") : ""
            theme: root.uiTheme
            Layout.fillWidth: true
            placeholderText: root.uiRevision >= 0
                ? root.tr("rules.search.placeholder", "Search by match value or comment")
                : ""
            text: section.searchText
            onTextChanged: {
                // A URL pasted from a browser is cleaned the way the add dialog
                // cleans it, as the terminal's search does.
                var norm = Rules.searchBoxText(text)
                if (norm !== text) {
                    text = norm    // re-enters with clean text and stores it
                    text = Qt.binding(function() { return section.searchText })
                    return
                }
                section.searchText = text
            }
            // Live search; explicit Search button below also commits the
            // current value (no-op other than clearing focus, since live
            // filtering already runs on every key press).
            Keys.onReturnPressed: section.searchText = text
            Keys.onEnterPressed: section.searchText = text
        }
        ThemedButton {
            theme: root.uiTheme
            text: root.tr("action.search", "Search")
            icon.source: root.uiIconSource("search")
            // Live filtering already runs via `onTextChanged`; this button
            // is here so users who prefer the Search-then-Enter idiom have
            // an explicit affordance. It also clears focus so the search
            // results list can take keyboard navigation.
            onClicked: section.searchText = section.searchText
        }
        ThemedButton {
            theme: root.uiTheme
            text: root.tr("action.clear", "Clear")
            icon.source: root.uiIconSource("clear")
            visible: section.searchText !== ""
            onClicked: section.searchText = ""
        }
    }

    // Sort / filter bar, on its own row below the search field. The Flow wraps
    // onto more rows when narrow; the Item is what the layout sizes, so a
    // second row pushes the table down (LESSONS_LEARNED recipe 32).
    Item {
        Layout.fillWidth: true
        Layout.preferredHeight: filterBar.height
        Flow {
            id: filterBar
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingMd

            Label {
                id: sortLabel
                text: root.uiRevision >= 0 ? root.tr("rules.sort.label", "Sort") : ""
                color: root.textColor
                verticalAlignment: Text.AlignVCenter
                height: sortCombo.height
            }
            ThemedComboBox {
                id: sortCombo
                accessibleLabel: root.uiRevision >= 0 ? root.tr("rules.sort.label", "Sort") : ""
                theme: root.uiTheme
                implicitWidth: 220
                model: Rules.RULES_SORT_COLUMNS
                function sortLabel(id) { return root.tr("rules.sort." + id, id) }
                labelResolver: function(item) { return sortCombo.sortLabel(item) }
                currentIndex: Pure.optionIndexByValue(model, "by-display-order", 0)
                // Set imperatively: Qt's ComboBox dropped a `displayText`
                // binding once `onActivated` moved `currentIndex`, and the
                // closed control showed the raw model id.
                Component.onCompleted: sortCombo.displayText = sortCombo.sortLabel(sortCombo.model[sortCombo.currentIndex])
                popup.width: root.comboPopupWidth(sortCombo, model, "",
                    function(item) { return sortCombo.sortLabel(item) })
                onActivated: {
                    section.sortBy = model[currentIndex]
                    section.sortDir = "asc"
                    section.applySort()
                    sortCombo.displayText = sortCombo.sortLabel(model[currentIndex])
                }
                Connections {
                    target: root
                    // `sortCombo` is briefly null while the section is built.
                    function onUiRevisionChanged() {
                        if (!sortCombo) return
                        sortCombo.displayText = sortCombo.sortLabel(sortCombo.model[sortCombo.currentIndex])
                    }
                }
            }

            Label {
                id: statusLabel
                text: root.uiRevision >= 0 ? root.tr("rules.filter.enabled.label", "Status") : ""
                color: root.textColor
                verticalAlignment: Text.AlignVCenter
                height: enabledFilterCombo.height
            }
            ThemedComboBox {
                id: enabledFilterCombo
                accessibleLabel: root.uiRevision >= 0 ? root.tr("rules.filter.enabled.label", "Status") : ""
                theme: root.uiTheme
                implicitWidth: 220
                model: Rules.RULES_STATUS_FILTERS
                function statusLabel(id) { return root.tr("rules.filter.enabled." + id, id) }
                labelResolver: function(item) { return enabledFilterCombo.statusLabel(item) }
                currentIndex: 0
                Component.onCompleted: enabledFilterCombo.displayText = enabledFilterCombo.statusLabel(enabledFilterCombo.model[enabledFilterCombo.currentIndex])
                popup.width: root.comboPopupWidth(enabledFilterCombo, model, "",
                    function(item) { return enabledFilterCombo.statusLabel(item) })
                onActivated: {
                    section.filterEnabled = model[currentIndex]
                    enabledFilterCombo.displayText = enabledFilterCombo.statusLabel(model[currentIndex])
                }
                Connections {
                    target: root
                    function onUiRevisionChanged() {
                        if (!enabledFilterCombo) return
                        enabledFilterCombo.displayText = enabledFilterCombo.statusLabel(enabledFilterCombo.model[enabledFilterCombo.currentIndex])
                    }
                }
            }

            Label {
                id: typeLabel
                text: root.uiRevision >= 0 ? root.tr("rules.filter.type.label", "Type") : ""
                color: root.textColor
                verticalAlignment: Text.AlignVCenter
                height: typeFilterCombo.height
            }
            ThemedComboBox {
                id: typeFilterCombo
                accessibleLabel: root.uiRevision >= 0 ? root.tr("rules.filter.type.label", "Type") : ""
                theme: root.uiTheme
                implicitWidth: 240
                model: Rules.RULES_TYPE_FILTERS
                function typeLabel(id) {
                    if (id === "all") return root.tr("rules.filter.type.all", "All types")
                    return root.ruleTypeChoiceLabel(id)
                }
                labelResolver: function(item) { return typeFilterCombo.typeLabel(item) }
                currentIndex: 0
                Component.onCompleted: typeFilterCombo.displayText = typeFilterCombo.typeLabel(typeFilterCombo.model[typeFilterCombo.currentIndex])
                popup.width: root.comboPopupWidth(typeFilterCombo, model, "",
                    function(item) { return typeFilterCombo.typeLabel(item) })
                onActivated: {
                    section.filterType = model[currentIndex]
                    typeFilterCombo.displayText = typeFilterCombo.typeLabel(model[currentIndex])
                }
                Connections {
                    target: root
                    function onUiRevisionChanged() {
                        if (!typeFilterCombo) return
                        typeFilterCombo.displayText = typeFilterCombo.typeLabel(typeFilterCombo.model[typeFilterCombo.currentIndex])
                    }
                }
            }

            Label {
                id: routeFilterLabel
                text: root.uiRevision >= 0 ? root.tr("rules.filter.route.label", "Connection") : ""
                color: root.textColor
                verticalAlignment: Text.AlignVCenter
                height: routeFilterCombo.height
            }
            ThemedComboBox {
                id: routeFilterCombo
                accessibleLabel: root.uiRevision >= 0 ? root.tr("rules.filter.route.label", "Connection") : ""
                theme: root.uiTheme
                implicitWidth: 200
                model: Rules.RULES_ROUTE_FILTERS
                function routeLabelFor(id) {
                    if (id === "all") return root.tr("rules.filter.route.all", "All connections")
                    if (id === "unsure") return root.tr("rules.filter.route.unsure", "Checking")
                    if (id === "block") return root.tr("rules.filter.route.denied", "Denied")
                    return root.routeLabel(id)
                }
                labelResolver: function(item) { return routeFilterCombo.routeLabelFor(item) }
                currentIndex: 0
                Component.onCompleted: routeFilterCombo.displayText = routeFilterCombo.routeLabelFor(routeFilterCombo.model[routeFilterCombo.currentIndex])
                popup.width: root.comboPopupWidth(routeFilterCombo, model, "",
                    function(item) { return routeFilterCombo.routeLabelFor(item) })
                onActivated: {
                    section.filterRoute = model[currentIndex]
                    routeFilterCombo.displayText = routeFilterCombo.routeLabelFor(model[currentIndex])
                }
                Connections {
                    target: root
                    function onUiRevisionChanged() {
                        if (!routeFilterCombo) return
                        routeFilterCombo.displayText = routeFilterCombo.routeLabelFor(routeFilterCombo.model[routeFilterCombo.currentIndex])
                    }
                }
            }
            // The rules the service authored on its own, apart from the user's.
            CheckBox {
                id: autoAddedFilterCheck
                text: root.uiRevision >= 0
                    ? root.tr("rules.filter.auto-added", "Auto-added only") : ""
                checked: section.filterAutoAddedOnly
                onToggled: section.filterAutoAddedOnly = checked
                contentItem: Text {
                    text: autoAddedFilterCheck.text
                    color: root.textColor
                    leftPadding: autoAddedFilterCheck.indicator.width + autoAddedFilterCheck.spacing
                    verticalAlignment: Text.AlignVCenter
                }
            }
            CheckBox {
                id: notWorkingFilterCheck
                text: root.uiRevision >= 0
                    ? root.tr("rules.filter.show-not-working", "Show rules that do not work") : ""
                checked: section.showNotWorking
                onToggled: section.showNotWorking = checked
                Accessible.name: text
                Accessible.description: root.uiRevision >= 0
                    ? root.tr("rules.filter.show-not-working-tooltip",
                        "Rules whose value cannot be applied are kept in your set and shown with the reason. Delete one to remove it. Rules for other systems stay in the rules file and are applied only there.")
                    : ""
                ToolTip.visible: hovered && root.prefs.tooltipsEnabled
                ToolTip.text: Accessible.description
                contentItem: Text {
                    text: notWorkingFilterCheck.text
                    color: root.textColor
                    leftPadding: notWorkingFilterCheck.indicator.width + notWorkingFilterCheck.spacing
                    verticalAlignment: Text.AlignVCenter
                }
            }
            // «Recent»: what the user added, changed or deleted lately.
            CheckBox {
                id: recentFilterCheck
                text: root.uiRevision >= 0 ? root.tr("rules.filter.recent.label", "Recent") : ""
                checked: section.filterRecent
                onToggled: section.filterRecent = checked
                Accessible.name: text
                Accessible.description: root.uiRevision >= 0
                    ? root.tr("rules.filter.recent.tooltip",
                        "Show only the rules you added or changed lately, newest first, and the ones you deleted.")
                    : ""
                ToolTip.visible: hovered && root.prefs.tooltipsEnabled
                ToolTip.delay: 400
                ToolTip.text: Accessible.description
                contentItem: Text {
                    text: recentFilterCheck.text
                    color: root.textColor
                    leftPadding: recentFilterCheck.indicator.width + recentFilterCheck.spacing
                    verticalAlignment: Text.AlignVCenter
                }
            }
            ThemedComboBox {
                id: recentPeriodCombo
                theme: root.uiTheme
                visible: section.filterRecent
                implicitWidth: 160
                model: [ "hour", "today", "week" ]
                function periodLabel(id) {
                    if (id === "hour") return root.tr("rules.filter.recent.hour", "Last hour")
                    if (id === "week") return root.tr("rules.filter.recent.week", "7 days")
                    return root.tr("rules.filter.recent.today", "Today")
                }
                labelResolver: function(item) { return recentPeriodCombo.periodLabel(item) }
                currentIndex: 1
                Accessible.name: root.uiRevision >= 0
                    ? root.tr("rules.filter.recent.period", "Period of recent changes") : ""
                Component.onCompleted: recentPeriodCombo.displayText = recentPeriodCombo.periodLabel(recentPeriodCombo.model[recentPeriodCombo.currentIndex])
                popup.width: root.comboPopupWidth(recentPeriodCombo, model, "",
                    function(item) { return recentPeriodCombo.periodLabel(item) })
                onActivated: {
                    section.recentPeriod = model[currentIndex]
                    recentPeriodCombo.displayText = recentPeriodCombo.periodLabel(model[currentIndex])
                }
                Connections {
                    target: root
                    function onUiRevisionChanged() {
                        if (!recentPeriodCombo) return
                        recentPeriodCombo.displayText = recentPeriodCombo.periodLabel(recentPeriodCombo.model[recentPeriodCombo.currentIndex])
                    }
                }
            }
        }
    }

    // What «Recent» found besides single rules: a replaced set, where the
    // stored history starts, a failed read.
    ColumnLayout {
        id: recentPanel
        Layout.fillWidth: true
        visible: section.filterRecent
        spacing: root.uiTheme.spacingXxs
        Label {
            Layout.fillWidth: true
            visible: section.recentLoading
            text: root.uiRevision >= 0 ? root.tr("rules.recent.loading", "Reading recent changes\u2026") : ""
            color: root.mutedTextColor
        }
        Label {
            Layout.fillWidth: true
            visible: section.recentFailure !== ""
            wrapMode: Text.WordWrap
            text: root.uiRevision >= 0 && section.recentFailure !== ""
                ? root.tr("rules.recent.failed", "Recent changes could not be read: {reason}")
                    .replace("{reason}", root.ipcErrorLabel(section.recentFailure))
                : ""
            color: root.uiTheme.colorDanger
            Accessible.role: Accessible.AlertMessage
            Accessible.name: text
        }
        Label {
            Layout.fillWidth: true
            visible: !section.recentLoading && section.recentFailure === ""
                && displayModel.count === 0 && section.recentReplaced.length === 0
                && section.recentDeleted.length === 0
            text: root.uiRevision >= 0
                ? root.tr("rules.recent.none", "No changes in this period.") : ""
            color: root.mutedTextColor
        }
        Repeater {
            model: section.recentReplaced
            delegate: ColumnLayout {
                id: replacedEntry
                required property var modelData
                property bool expanded: false
                Layout.fillWidth: true
                spacing: root.uiTheme.spacingXxs
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: root.uiRevision >= 0
                            ? root.tr("rules.recent.replaced", "{time} \u00b7 Rule set replaced, rules in it: {count}")
                                .replace("{time}", section.recentTimeText(replacedEntry.modelData.at))
                                .replace("{count}", String(replacedEntry.modelData.count))
                            : ""
                        color: root.textColor
                        Accessible.role: Accessible.StaticText
                        Accessible.name: text
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        visible: replacedEntry.modelData.members.length > 0
                        text: root.uiRevision >= 0
                            ? (replacedEntry.expanded
                                ? root.tr("action.hide-details", "Hide details")
                                : root.tr("action.show-details", "Show details"))
                            : ""
                        Accessible.name: text
                        onClicked: replacedEntry.expanded = !replacedEntry.expanded
                    }
                }
                Repeater {
                    model: replacedEntry.expanded ? replacedEntry.modelData.members : []
                    delegate: Label {
                        required property var modelData
                        Layout.fillWidth: true
                        Layout.leftMargin: 28
                        elide: Text.ElideRight
                        textFormat: Text.PlainText
                        text: root.uiRevision >= 0
                            ? root.ruleTypeLabel(modelData.ruleType) + "  "
                                + Pure.displayText(modelData.matchValue) + "  \u2192  "
                                + root.routeLabel(String(modelData.targetRoute || ""))
                            : ""
                        color: root.mutedTextColor
                    }
                }
                Label {
                    Layout.leftMargin: 28
                    visible: replacedEntry.expanded
                        && replacedEntry.modelData.count > replacedEntry.modelData.members.length
                    text: root.uiRevision >= 0
                        ? root.tr("rules.recent.replaced-more", "and {count} more")
                            .replace("{count}", String(replacedEntry.modelData.count
                                - replacedEntry.modelData.members.length))
                        : ""
                    color: root.mutedTextColor
                }
            }
        }
        Label {
            Layout.fillWidth: true
            visible: section.recentHistoryStart > 0
            wrapMode: Text.WordWrap
            text: root.uiRevision >= 0 && section.recentHistoryStart > 0
                ? root.tr("rules.recent.history-start",
                    "History is kept from {time}; what changed before that cannot be shown.")
                    .replace("{time}", section.recentStampText(section.recentHistoryStart))
                : ""
            color: root.mutedTextColor
        }
        Label {
            Layout.fillWidth: true
            visible: section.recentTruncated
            wrapMode: Text.WordWrap
            text: root.uiRevision >= 0
                ? root.tr("rules.recent.truncated", "Only the latest changes are shown; choose a shorter period to see all of them.")
                : ""
            color: root.mutedTextColor
        }
    }

    // Empty state moved above the table so
    // it stays a direct ColumnLayout child (full-width, centred) while the
    // header + list move inside the horizontal Flickable below. Exactly
    // one of {empty-state, table} is visible at a time (count 0 vs > 0).
    ColumnLayout {
        Layout.fillWidth: true
        Layout.fillHeight: true
        Layout.alignment: Qt.AlignHCenter | Qt.AlignVCenter
        spacing: root.uiTheme.spacingMd
        visible: !root.rulesModel || root.rulesModel.count === 0
        // Rules are editable with or without a running service — offline edits
        // are parked and offered to the service when it comes up — so this
        // state must never blame the service for an empty table. It has exactly
        // two causes: no rule set is bound (nothing to load), or a bound set
        // that is genuinely empty.
        Item { Layout.fillHeight: true }
        Label {
            Layout.alignment: Qt.AlignHCenter
            text: section._sourcePathFor("primary") === ""
                    && section._sourcePathFor("secondary") === ""
                ? root.tr("rules.empty.no-source.title", "No rule set loaded")
                : root.tr("rules.empty.title", "No rules yet")
            color: root.textColor
            font.pixelSize: 18
            font.bold: true
            horizontalAlignment: Text.AlignHCenter
        }
        // One click to the set the quick-load points at, whatever the answer
        // to the banner's offer was.
        ThemedButton {
            Layout.alignment: Qt.AlignHCenter
            theme: root.uiTheme
            highlighted: true
            visible: root.uiRevision >= 0 && root.ruleSetOfferName !== ""
                && !root.rulesSourceIsUserBound()
            enabled: !section.rulesLocked
            text: root.uiRevision >= 0
                ? root.tr("rules.empty.load-set", "Load the rule set «{name}»")
                    .replace("{name}", Pure.displayText(root.ruleSetOfferName))
                : ""
            Accessible.role: Accessible.Button
            Accessible.name: text
            onClicked: root.loadOfferedRuleSet()
        }
        Label {
            Layout.alignment: Qt.AlignHCenter
            Layout.maximumWidth: 480
            text: section._sourcePathFor("primary") === ""
                    && section._sourcePathFor("secondary") === ""
                ? root.tr("rules.empty.no-source.body",
                    "Pick a rule set above and press Load, or add a rule by hand. "
                    + "The background service is not needed for this.")
                : root.tr(
                    "rules.empty.body",
                    "Add your first rule to send the sites you choose through the additional connection.")
            color: root.uiTheme.colorTextMuted
            wrapMode: Text.WordWrap
            horizontalAlignment: Text.AlignHCenter
        }
        ThemedButton {
            Layout.alignment: Qt.AlignHCenter
            theme: root.uiTheme
            text: root.tr("rules.empty.cta", "Add your first rule")
            icon.source: root.uiIconSource("add")
            enabled: !section.rulesLocked
            onClicked: {
                root.editingRule = -1
                root.ruleDialog.resetForEdit()
                root.ruleDialog.open()
            }
        }
        Item { Layout.fillHeight: true }
    }

    // Column header row with click-to-sort. Arrow indicator (▲/▼) appears
    // next to the active column; clicking the same column flips the
    // direction, clicking another column resets to ascending.
    //
    // Header + list wrapped in a horizontal,
    // header-pinned Flickable so wide content (user-widened columns) is
    // reachable via a horizontal scrollbar. `contentWidth` is
    // max(viewport, tableContentWidth): when there's slack the comment
    // column (fillWidth) absorbs it exactly as before; once columns exceed
    // the viewport the scrollbar appears. `contentHeight == height` +
    // HorizontalFlick keeps the header pinned; the ListView keeps its own
    // vertical scrollbar.
    Flickable {
        id: rulesTableScroll
        Layout.fillWidth: true
        Layout.fillHeight: true
        visible: root.rulesModel && root.rulesModel.count > 0
        clip: true
        contentWidth: Math.max(width, section.tableContentWidth)
        contentHeight: height
        flickableDirection: Flickable.HorizontalFlick
        boundsBehavior: Flickable.StopAtBounds
        ScrollBar.horizontal: ScrollBar {
            policy: ScrollBar.AsNeeded
            active: true
        }

    Frame {
        id: rulesHeaderFrame
        x: 0
        y: 0
        width: rulesTableScroll.contentWidth
        padding: root.uiTheme.spacingSm
        background: Rectangle {
            color: root.uiTheme.colorPanel
            border.width: root.uiTheme.borderWidth
            border.color: root.uiTheme.stateDefaultBorder
            radius: root.uiTheme.radiusSm
        }
        RowLayout {
            anchors.fill: parent
            spacing: root.uiTheme.spacingMd

            // Leading selection column header.
            // Tri-state checkbox: empty when no visible rows are selected,
            // fully checked when every visible row is selected, partially
            // checked when only some are. Clicking it selects every
            // visible row, or clears the selection if any rows are
            // already selected. Width matches the per-row CheckBox cell.
            CheckBox {
                id: headerSelectAll
                Layout.preferredWidth: 32
                Layout.alignment: Qt.AlignVCenter
                tristate: true
                checkState: {
                    // Bind to selectedCount + uiRevision so the tri-state
                    // chip refreshes when the selection or filter changes.
                    var _refresh = section.selectedCount + root.uiRevision
                    var state = section._visibleSelectionState()
                    if (state === 1) return Qt.Checked
                    if (state === 2) return Qt.PartiallyChecked
                    return Qt.Unchecked
                }
                onClicked: section._toggleSelectAllVisible()
                Accessible.name: root.uiRevision >= 0
                    ? root.tr("action.select-all", "Select all") : ""
                Accessible.description: ToolTip.text
                ToolTip.visible: hovered
                ToolTip.delay: 400
                ToolTip.text: root.tr("rules.column.select-tooltip",
                    "Select / deselect all visible rules for bulk actions.")
            }

            // Reusable resize-handle component. Sits between two header cells
            // and drags the width of the column to its left. The actual width
            // values live on `section.col*Width`; every delegate row reads
            // them so columns stay aligned even after the user drags.
            component ResizeHandle: Item {
                property var widthProp
                property string widthKey: ""
                Layout.preferredWidth: 6
                Layout.fillHeight: true
                MouseArea {
                    anchors.fill: parent
                    anchors.leftMargin: -3
                    anchors.rightMargin: -3
                    cursorShape: Qt.SplitHCursor
                    hoverEnabled: true
                    property real startX: 0
                    property int startWidth: 0
                    onPressed: function(mouse) {
                        startX = mouse.x
                        startWidth = section[parent.widthKey]
                    }
                    onPositionChanged: function(mouse) {
                        if (!pressed) return
                        var delta = mouse.x - startX
                        var nw = Math.max(section.columnMinWidth, startWidth + delta)
                        section[parent.widthKey] = nw
                    }
                }
                Rectangle {
                    anchors.verticalCenter: parent.verticalCenter
                    width: 1
                    height: parent.height * 0.6
                    color: root.uiTheme.stateDefaultBorder
                    opacity: 0.5
                }
            }

            // ID column header → sorts by display-order
            MouseArea {
                Layout.preferredWidth: section.colIdWidth
                Layout.preferredHeight: idHeader.implicitHeight
                cursorShape: Qt.PointingHandCursor
                hoverEnabled: true
                onClicked: section.setSortBy("by-display-order")
                Label {
                    id: idHeader
                    anchors.fill: parent
                    text: root.tr("rules.column.id", "ID") + " " + section.sortArrowFor("by-display-order")
                    color: section.sortBy === "by-display-order" ? root.uiTheme.colorAccent : root.textColor
                    font.bold: true
                    verticalAlignment: Text.AlignVCenter
                }
            }

            ResizeHandle { widthKey: "colIdWidth" }

            // Type column header → sorts by ruleType
            MouseArea {
                Layout.preferredWidth: section.colTypeWidth
                Layout.preferredHeight: typeHeader.implicitHeight
                cursorShape: Qt.PointingHandCursor
                hoverEnabled: true
                onClicked: section.setSortBy("by-type")
                Label {
                    id: typeHeader
                    anchors.fill: parent
                    text: root.tr("rules.column.type", "Type") + " " + section.sortArrowFor("by-type")
                    color: section.sortBy === "by-type" ? root.uiTheme.colorAccent : root.textColor
                    font.bold: true
                    verticalAlignment: Text.AlignVCenter
                }
            }

            ResizeHandle { widthKey: "colTypeWidth" }

            // Match value column header → sorts by matchValue
            MouseArea {
                Layout.preferredWidth: section.colMatchWidth
                Layout.preferredHeight: matchHeader.implicitHeight
                cursorShape: Qt.PointingHandCursor
                hoverEnabled: true
                onClicked: section.setSortBy("by-match-value")
                Label {
                    id: matchHeader
                    anchors.fill: parent
                    text: root.tr("rules.column.match-value", "Match value") + " " + section.sortArrowFor("by-match-value")
                    color: section.sortBy === "by-match-value" ? root.uiTheme.colorAccent : root.textColor
                    font.bold: true
                    verticalAlignment: Text.AlignVCenter
                }
            }

            ResizeHandle { widthKey: "colMatchWidth" }

            // Spacer to align with the route icon column in delegate
            Item { Layout.preferredWidth: 20 }

            // Route column header → sorts by targetRoute
            MouseArea {
                Layout.preferredWidth: section.colRouteWidth
                Layout.preferredHeight: routeHeader.implicitHeight
                cursorShape: Qt.PointingHandCursor
                hoverEnabled: true
                onClicked: section.setSortBy("by-route")
                Label {
                    id: routeHeader
                    anchors.fill: parent
                    text: root.tr("rules.column.route", "Connection") + " " + section.sortArrowFor("by-route")
                    color: section.sortBy === "by-route" ? root.uiTheme.colorAccent : root.textColor
                    font.bold: true
                    verticalAlignment: Text.AlignVCenter
                }
            }

            // Main route column header → sorts by what the last check found
            MouseArea {
                visible: section.mainRouteColumnVisible
                Layout.preferredWidth: section.colMainRouteWidth
                Layout.preferredHeight: mainRouteHeader.implicitHeight
                cursorShape: Qt.PointingHandCursor
                hoverEnabled: true
                onClicked: section.setSortBy("by-main-route")
                ToolTip.visible: containsMouse && root.prefs.tooltipsEnabled
                ToolTip.delay: 400
                ToolTip.text: root.tr("rules.column.main-route-tooltip",
                    "What the last check found: does this address answer over the main connection. Appears after \"Check the main connection\".")
                Label {
                    id: mainRouteHeader
                    anchors.fill: parent
                    text: root.tr("rules.column.main-route", "Main connection") + " " + section.sortArrowFor("by-main-route")
                    color: section.sortBy === "by-main-route" ? root.uiTheme.colorAccent : root.textColor
                    font.bold: true
                    elide: Text.ElideRight
                    verticalAlignment: Text.AlignVCenter
                }
            }

            // Enable column header (compact). Click bulk-toggles all
            // visible rows on/off (kept as a convenience — the same
            // action is also available via the bulk-ops bar on the
            // selected subset).
            MouseArea {
                Layout.preferredWidth: 28
                Layout.preferredHeight: enabledHeader.implicitHeight
                cursorShape: Qt.PointingHandCursor
                hoverEnabled: true
                onClicked: section._bulkToggleEnabled()
                ToolTip.visible: containsMouse
                ToolTip.delay: 400
                ToolTip.text: root.tr("rules.column.enabled-tooltip",
                    "Click to toggle all visible rules on/off.")
                Label {
                    id: enabledHeader
                    anchors.fill: parent
                    text: root.tr("rules.column.enabled", "On")
                    color: root.textColor
                    font.bold: true
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }

            // Comment column header (no sort — rules-file format keeps the
            // comment as free-form metadata; sorting by it has no semantic
            // meaning in the policy domain). Comment column takes the
            // remaining width via `Layout.fillWidth` and lives at the very
            // right edge of the table.
            Label {
                Layout.fillWidth: true
                text: root.tr("rules.column.comment", "Comment")
                color: root.textColor
                font.bold: true
                elide: Text.ElideRight
                verticalAlignment: Text.AlignVCenter
            }
        }
    }

    // The filtered + sorted projection of `root.rulesModel`.
    // Rebuilt by `section.rebuildDisplay()`. Non-visual; lives inside the
    // Flickable purely for scoping.
    ListModel { id: displayModel }

    ListView {
        id: rulesListView
        anchors.top: rulesHeaderFrame.bottom
        anchors.left: parent.left
        width: rulesTableScroll.contentWidth
        height: rulesTableScroll.height - rulesHeaderFrame.height
        clip: true
        // Recycle delegates instead of
        // destroying + recreating them on scroll / when the section is
        // re-shown. With ~300 imported rows this is the dominant cost of
        // "switching sections is slow after loading a preset": every show
        // rebuilt the visible delegates from scratch. All delegate state is
        // bound to `model`/`index`, so reuse is safe. `cacheBuffer` keeps a
        // screenful above/below realised so scrolling doesn't thrash.
        reuseItems: true
        cacheBuffer: 600
        // The keyboard reaches a rule as the mouse does: Tab into the list,
        // arrows move the selection, Enter opens the rule for editing.
        activeFocusOnTab: true
        keyNavigationEnabled: true
        currentIndex: -1
        Accessible.role: Accessible.List
        Accessible.name: root.tr("rules.nav.list", "Rules list")
        onCurrentIndexChanged: {
            if (currentIndex >= 0 && currentIndex < displayModel.count)
                root.selectedRule = displayModel.get(currentIndex).masterIndex
        }
        Keys.onReturnPressed: section._editSelectedRule()
        Keys.onEnterPressed: section._editSelectedRule()
        // Tab lands here before any row is current: frame the visible table.
        Rectangle {
            parent: rulesTableScroll
            anchors.fill: parent
            z: 30
            visible: rulesListView.activeFocus && rulesListView.currentIndex < 0
            color: "transparent"
            radius: root.uiTheme.radiusSm
            border.width: root.uiTheme.focusBorderWidth
            border.color: root.uiTheme.stateFocusedBorder
        }
        // Vertical scrollbar pinned to the VIEWPORT's right edge.
        // The ListView width == table contentWidth (wider than the
        // viewport when columns are widened), so the attached bar normally sits
        // at the CONTENT's right edge — off-screen until the horizontal bar is
        // dragged all the way right. We REPARENT it into the horizontal
        // Flickable and bind x = contentX + viewportW - barW so it tracks the
        // viewport. Reparenting keeps the attached size/position wiring to this
        // ListView intact (the attachment binds to contentY, not to the parent),
        // so no manual sync / feedback loop. Earlier attempt that only set `x`
        // failed because the ListView's own anchoring overrode it.
        ScrollBar.vertical: ScrollBar {
            policy: ScrollBar.AsNeeded
            active: true
            parent: rulesTableScroll
            z: 20
            width: 12
            y: rulesHeaderFrame.height
            height: rulesListView.height
            x: rulesTableScroll.contentX + rulesTableScroll.width - width
        }
        spacing: 0
        // Bound to the filtered+sorted VIEW, not the master model,
        // so virtualization realizes only ~one viewport of delegates.
        model: displayModel
        delegate: Frame {
            id: ruleDelegate
            width: ListView.view ? ListView.view.width : 0
            padding: root.uiTheme.spacingSm
            readonly property int rowGap: root.uiTheme.spacingSm - root.uiTheme.spacingXxs
            topInset: rowGap
            // DisplayModel holds ONLY rows passing the filter, so
            // every delegate is visible and its height is the real content
            // height (no more lazy Loader / height-0 trickery that defeated
            // virtualization — note).
            height: rowLayout.implicitHeight + padding * 2 + rowGap
            // Per-row validation state. Defaults to "valid" when the
            // backend snapshot omits the field — keeps backwards
            // compatibility with rows that don't carry validation yet.
            readonly property string validationStatus: String(model.validationStatus || "valid")
            readonly property bool validationError: validationStatus === "error"
            readonly property bool validationWarning: validationStatus === "warning"
            // Reactive flag: is THIS row marked in the bulk-selection set?
            // Bound through selectedCount + uiRevision so it refreshes the
            // delegate's checkbox and background tint whenever the user
            // toggles selection on any row.
            readonly property bool isSelectedForBulk: {
                var _refresh = section.selectedCount + root.uiRevision
                return !!section.selectedRowIds[String(model.ruleKey || "")]
            }
            // Single-selection highlight keyed on the UNIQUE master index, not
            // the rule id (ids collide across routes → two rows would light up).
            readonly property bool _isSelectedSingle:
                root.selectedRule >= 0 && root.selectedRule === model.masterIndex
            Accessible.role: Accessible.ListItem
            Accessible.name: root.uiRevision >= 0
                ? root.ruleTypeLabel(model.ruleType) + ": " + Pure.displayText(model.matchValue) : ""
            Accessible.selected: ruleDelegate._isSelectedSingle
            background: CardSurface {
                theme: root.uiTheme
                selected: ruleDelegate._isSelectedSingle || ruleDelegate.isSelectedForBulk
                cornerRadius: root.uiTheme.radiusSm
                overrideFill: (ruleDelegate.isSelectedForBulk || ruleDelegate._isSelectedSingle)
                    ? root.uiTheme.colorSelection
                    : "transparent"
                overrideBorder: ruleDelegate.validationError
                    ? root.uiTheme.colorDanger
                    : ruleDelegate.validationWarning
                        ? root.uiTheme.colorWarning
                        : "transparent"
                emphasizedBorder: ruleDelegate.validationError || ruleDelegate.validationWarning
                focused: ruleDelegate.ListView.isCurrentItem && rulesListView.activeFocus
            }
            // Тело строки строится ЛЕНИВО. Пока строка скрыта
            // фильтром (visible === false), Loader неактивен и карточка/иконки/
            // лейблы/чекбоксы НЕ создаются. Раньше ListView строил все ~300
            // делегатов целиком, чтобы узнать, что у скрытых высота 0 — отсюда
            // многосекундный фильтр по типу/статусу/поиску. Frame остаётся
            // корнем делегата, поэтому model/index доступны в инлайновом
            // Component без оговорок.
            // ПРИМЕЧАНИЕ: дочерние элементы ниже намеренно оставлены на отступе
            // тела делегата — чтобы не переформатировать ~180 строк; вложенность
            // задаётся скобками, не отступом.
            // Row-body click target. Declared BENEATH the content ColumnLayout
            // (earlier in z-order) so Labels/Images (mouse-transparent) let
            // clicks fall through to it, while the per-row CheckBoxes on top get
            // their own clicks. Single click selects; double click edits.
            MouseArea {
                anchors.fill: parent
                acceptedButtons: Qt.LeftButton
                onClicked: {
                    root.selectedRule = model.masterIndex
                    rulesListView.currentIndex = index
                }
                onDoubleClicked: {
                    root.selectedRule = model.masterIndex
                    rulesListView.currentIndex = index
                    section._editSelectedRule()
                }
            }
            ColumnLayout {
                id: rowLayout
                anchors.fill: parent
                spacing: root.uiTheme.spacingXxs
                RowLayout {
                    id: rowContent
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingMd
                    // Selection checkbox at
                    // the very left of every row. Drives the bulk-ops
                    // bar (delete / enable / disable / move-to-route).
                    // Decoupled from the per-row enable toggle, which
                    // now lives just before the Comment column.
                    CheckBox {
                        Layout.preferredWidth: 32
                        Layout.alignment: Qt.AlignVCenter
                        enabled: model.masterIndex >= 0
                        checked: ruleDelegate.isSelectedForBulk
                        onToggled: section._setRowSelected(model.masterIndex, checked)
                        Accessible.name: ToolTip.text + ": " + Pure.displayText(model.matchValue)
                        ToolTip.visible: hovered
                        ToolTip.delay: 400
                        ToolTip.text: root.tr("rules.action.select-row",
                            "Select this rule for bulk actions")
                    }
                    Image {
                        Layout.preferredWidth: 20
                        Layout.preferredHeight: 20
                        Layout.alignment: Qt.AlignVCenter
                        source: root.ruleLeadingIconSource(model.ruleType)
                        sourceSize.width: 20
                        sourceSize.height: 20
                        fillMode: Image.PreserveAspectFit
                        // Sync load: with reuseItems the async
                        // path re-fetched the icon on every delegate recycle,
                        // popping it blank→filled = the scroll "мельтешение".
                        // These are tiny cached SVGs, so sync is smooth.
                        asynchronous: false
                        cache: true
                        opacity: model.enabled ? 1.0 : 0.4
                    }
                    Label {
                        Layout.preferredWidth: section.colIdWidth
                        Layout.alignment: Qt.AlignVCenter
                        // Coerce to String: with reuseItems the
                        // delegate is briefly pooled (model detached → role
                        // reads undefined). A raw `model.id` then logged
                        // "Unable to assign [undefined] to QString" on EVERY
                        // recycle — 2960 such lines flooded the GUI log to
                        // 700 KB and the synchronous pipe-write per recycle
                        // added to scroll jank. `|| ""` tolerates the gap.
                        text: String(model.id || "")
                        color: root.textColor
                        opacity: model.enabled ? 1.0 : 0.5
                    }
                    // Spacer matching the resize handle width in the header,
                    // so cells line up under their respective header labels.
                    Item { Layout.preferredWidth: 6 }
                    Label {
                        Layout.preferredWidth: section.colTypeWidth
                        Layout.alignment: Qt.AlignVCenter
                        text: root.ruleTypeLabel(model.ruleType)
                        color: root.textColor
                        elide: Text.ElideRight
                        opacity: model.enabled ? 1.0 : 0.5
                    }
                    Item { Layout.preferredWidth: 6 }
                    Label {
                        Layout.preferredWidth: section.colMatchWidth
                        Layout.alignment: Qt.AlignVCenter
                        // Coerce to String (see model.id above):
                        // silences the pooled-delegate undefined→QString flood.
                        // A preset or an application path is someone else's text.
                        text: Pure.displayText(model.matchValue)
                        textFormat: Text.PlainText
                        // Invalid rule values are highlighted in danger
                        // colour so the bad value itself stands out, not
                        // just the row border.
                        color: ruleDelegate.validationError
                            ? root.uiTheme.colorDanger
                            : ruleDelegate.validationWarning
                                ? root.uiTheme.colorWarning
                                : root.textColor
                        font.bold: ruleDelegate.validationError
                        elide: Text.ElideRight
                        opacity: model.enabled ? 1.0 : 0.6
                    }
                    Item { Layout.preferredWidth: 6 }
                    Image {
                        Layout.preferredWidth: 20
                        Layout.preferredHeight: 20
                        Layout.alignment: Qt.AlignVCenter
                        source: root.routeIconSource(model.targetRoute)
                        sourceSize.width: 20
                        sourceSize.height: 20
                        fillMode: Image.PreserveAspectFit
                        // Sync load (see leading icon above).
                        asynchronous: false
                        cache: true
                        opacity: model.enabled ? 1.0 : 0.5
                    }
                    Label {
                        Layout.preferredWidth: section.colRouteWidth
                        Layout.alignment: Qt.AlignVCenter
                        // routeLabel resolves primary/secondary/block; do NOT
                        // use a binary ternary (a block would mislabel as
                        // Secondary via the fall-through).
                        readonly property bool unsure: Rules.rowIsVerify(model)
                        // A word, not the file's `?`: "Main (checking)".
                        text: root.uiRevision >= 0 && unsure
                            ? root.tr("rules.route-checking", "{route} (checking)")
                                .replace("{route}", root.routeLabel(model.targetRoute))
                            : root.routeLabel(model.targetRoute)
                        color: root.textColor
                        wrapMode: Text.WordWrap
                        opacity: model.enabled ? 1.0 : 0.5
                        Accessible.name: root.uiRevision >= 0 && unsure
                            ? root.routeLabel(model.targetRoute) + ", "
                                + root.tr("dialog.rule.verify", "Unsure — check where it works")
                            : root.routeLabel(model.targetRoute)
                        // What "checking" means is worth a hover.
                        HoverHandler { id: routeCellHover }
                        ToolTip.visible: routeCellHover.hovered && unsure
                        ToolTip.delay: 400
                        ToolTip.text: root.uiRevision >= 0 && unsure
                            ? root.tr("dialog.rule.verify-hint",
                                "Works through the connection it is written for. If the site or address does not open there but does through the other connection, NetRuleRouter offers to move the rule.")
                            : ""
                    }
                    // What the last main-route check found. A fact, not advice:
                    // a site can answer on the main route and still refuse to
                    // serve the user there, which is why the rule exists.
                    Label {
                        id: mainRouteCell
                        visible: section.mainRouteColumnVisible
                        Layout.preferredWidth: section.colMainRouteWidth
                        Layout.alignment: Qt.AlignVCenter
                        readonly property string mark: {
                            var slug = String(model.mainRoute || "")
                            if (slug !== "") return slug
                            return String(model.ruleType || "") === "zone"
                                && String(model.targetRoute || "") === "secondary" ? "zone" : ""
                        }
                        text: root.uiRevision >= 0 && mark !== ""
                            ? root.tr("rules.main-route." + mark, mark) : ""
                        color: mark === "silent" ? root.textColor : root.mutedTextColor
                        font.bold: mark === "silent"
                        elide: Text.ElideRight
                        opacity: model.enabled ? 1.0 : 0.5
                        Accessible.name: root.uiRevision >= 0 && mark !== ""
                            ? root.tr("rules.column.main-route", "Main connection") + ": " + text : ""
                        HoverHandler { id: mainRouteCellHover }
                        ToolTip.visible: mainRouteCellHover.hovered && mainRouteCell.mark !== ""
                        ToolTip.delay: 300
                        ToolTip.text: root.uiRevision >= 0 && mark !== ""
                            ? root.tr("rules.main-route." + mark + "-tooltip", "") : ""
                    }
                    // Compact per-row enable toggle. Was
                    // the leftmost column; moved here so the leading
                    // column is owned by the bulk-selection checkbox.
                    CheckBox {
                        Layout.preferredWidth: 28
                        Layout.alignment: Qt.AlignVCenter | Qt.AlignHCenter
                        enabled: !section.rulesLocked && model.masterIndex >= 0
                        checked: !!model.enabled
                        onToggled: {
                            section._setRuleEnabledAt(model.masterIndex, checked)
                            displayModel.setProperty(index, "enabled", checked)
                        }
                        Accessible.name: (root.uiRevision >= 0
                            ? root.tr("rules.column.enabled", "On") : "")
                            + ": " + Pure.displayText(model.matchValue)
                        Accessible.description: ToolTip.text
                        ToolTip.visible: hovered
                        ToolTip.delay: 400
                        ToolTip.text: checked
                            ? root.tr("rules.action.disable-rule",
                                "Disable this rule")
                            : root.tr("rules.action.enable-rule",
                                "Enable this rule")
                    }
                    // Comment cell. When the snapshot supplies a `commentKey`
                    // (preview/synthetic rows), localize via tr(); otherwise
                    // render the user-entered free-form `comment` verbatim.
                    // When the text is too long for the cell width, a hover
                    // tooltip surfaces the full string. Rightmost column.
                    Label {
                        id: commentCell
                        Layout.fillWidth: true
                        Layout.alignment: Qt.AlignVCenter
                        text: {
                            if (root.uiRevision < 0) return ""
                            var ck = String(model.commentKey || "")
                            if (ck !== "") return root.tr(ck, String(model.comment || ""))
                            return Pure.displayText(model.comment)
                        }
                        textFormat: Text.PlainText
                        color: root.mutedTextColor
                        elide: Text.ElideRight

                        ToolTip.text: commentCell.text
                        ToolTip.visible: commentCell.truncated && commentHover.containsMouse
                            && commentCell.text !== ""
                        ToolTip.delay: 400
                        HoverHandler {
                            id: commentHover
                            property bool containsMouse: hovered
                        }
                    }
                }
                // Validation message line — only visible for rows that
                // carry an error or warning. Picks up locale-aware text
                // from `validationMessageKey`; falls back to the generic
                // `rules.validation.error` / `.warning` strings.
                Label {
                    Layout.fillWidth: true
                    Layout.leftMargin: 28
                    // A confirmed override is said by its own mark below.
                    visible: (ruleDelegate.validationError || ruleDelegate.validationWarning)
                        && String(model.overrideMark || "") !== "granted"
                    wrapMode: Text.WordWrap
                    font.pixelSize: Math.max(11, root.uiTheme.baseFontSizePx - 1)
                    color: ruleDelegate.validationError
                        ? root.uiTheme.colorDanger
                        : root.uiTheme.colorWarning
                    text: {
                        if (root.uiRevision < 0) return ""
                        var key = String(model.validationMessageKey || "")
                        var fallback = ruleDelegate.validationError
                            ? root.tr("rules.validation.error", "Error — rule is inactive")
                            : root.tr("rules.validation.warning", "Valid with warnings")
                        var msg = key !== "" ? root.tr(key, fallback) : fallback
                        // Substitute {param} placeholders supplied by the
                        // backend validator (e.g. {octet}, {position}). Args
                        // are an object map sent in the snapshot.
                        var args = model.validationMessageArgs
                        if (args) {
                            for (var k in args) {
                                msg = msg.replace(new RegExp("\\{" + k + "\\}", "g"), String(args[k]))
                            }
                        }
                        return msg
                    }
                }
                // A value spelled as another type's: offer to re-file it there.
                // Only on this click: the program never moves a rule itself.
                ThemedButton {
                    id: moveToTypeButton
                    readonly property string targetType: ruleDelegate.validationError
                        ? Rules.misplacedTargetType(model.validationMessageKey) : ""
                    readonly property string targetLabel: root.uiRevision >= 0
                        ? root.ruleTypeLabel(targetType) : ""
                    theme: root.uiTheme
                    Layout.leftMargin: 28
                    Layout.fillWidth: false
                    visible: targetType !== ""
                    text: root.uiRevision >= 0
                        ? root.tr("rules.move-to-type.action", "Move to “{type}”")
                            .replace("{type}", targetLabel)
                        : ""
                    Accessible.name: text
                    Accessible.description: ToolTip.text
                    ToolTip.visible: hovered
                    ToolTip.delay: 400
                    ToolTip.text: root.uiRevision >= 0
                        ? root.tr("rules.move-to-type.tooltip",
                            "Give this rule the type its value is. The line moves to that section of the rules file.")
                        : ""
                    onClicked: root.moveRuleToType(model.masterIndex)
                }
                // Applied despite the protection of system programs, or asking
                // to be: the standing mark with the term left, and the one
                // action that changes it.
                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: 28
                    spacing: root.uiTheme.spacingSm
                    visible: String(model.overrideMark || "") !== ""
                    Rectangle {
                        id: overrideBadge
                        readonly property bool granted: String(model.overrideMark || "") === "granted"
                        Layout.alignment: Qt.AlignVCenter
                        radius: root.uiTheme.radiusSm
                        color: "transparent"
                        border.width: granted ? 2 : 1
                        border.color: root.uiTheme.colorWarning
                        implicitWidth: overrideBadgeLabel.implicitWidth + root.uiTheme.spacingSm * 2
                        implicitHeight: overrideBadgeLabel.implicitHeight + root.uiTheme.spacingXxs * 2
                        Label {
                            id: overrideBadgeLabel
                            anchors.centerIn: parent
                            text: root.uiRevision >= 0
                                ? section.overrideBadgeText(model.overrideMark, model.overrideUntil)
                                : ""
                            color: root.uiTheme.colorWarning
                            font.bold: overrideBadge.granted
                            font.pixelSize: Math.max(10, root.uiTheme.baseFontSizePx - 2)
                        }
                        Accessible.role: Accessible.StaticText
                        Accessible.name: overrideBadgeLabel.text
                    }
                    ThemedButton {
                        id: overrideActionButton
                        theme: root.uiTheme
                        Layout.fillWidth: false
                        // Taking a confirmation back only restores the
                        // protection, so a lock on rule edits does not hold it.
                        enabled: overrideBadge.granted || !section.rulesLocked
                        text: root.uiRevision >= 0
                            ? (overrideBadge.granted
                                ? root.tr("rules.override.revoke", "Revoke")
                                : root.tr("rules.override.confirm", "Confirm…"))
                            : ""
                        Accessible.name: text
                        Accessible.description: ToolTip.text
                        ToolTip.visible: hovered
                        ToolTip.delay: 400
                        ToolTip.text: root.uiRevision >= 0
                            ? (overrideBadge.granted
                                ? root.tr("rules.override.revoke-tooltip",
                                    "Take the confirmation back: the protection holds the rule again.")
                                : root.tr("rules.override.confirm-tooltip",
                                    "See what the rule would take, then apply it despite the protection for a time you choose."))
                            : ""
                        onClicked: overrideBadge.granted
                            ? section.revokeOverride(model.masterIndex)
                            : section.openOverrideConfirm(model.masterIndex)
                    }
                }
                // «Recent»: added or changed, and when. A changed rule says what
                // it was before on hover.
                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: 28
                    spacing: root.uiTheme.spacingSm
                    visible: String(model.recentMark || "") !== ""
                    Rectangle {
                        id: recentBadge
                        readonly property bool changed: String(model.recentMark || "") === "changed"
                        Layout.alignment: Qt.AlignVCenter
                        radius: root.uiTheme.radiusSm
                        color: "transparent"
                        border.width: 1
                        border.color: root.uiTheme.colorAccent
                        implicitWidth: recentBadgeLabel.implicitWidth + root.uiTheme.spacingSm * 2
                        implicitHeight: recentBadgeLabel.implicitHeight + root.uiTheme.spacingXxs * 2
                        Label {
                            id: recentBadgeLabel
                            anchors.centerIn: parent
                            text: root.uiRevision >= 0
                                ? (recentBadge.changed
                                    ? root.tr("rules.recent.changed", "changed")
                                    : root.tr("rules.recent.added", "added"))
                                : ""
                            color: root.uiTheme.colorAccent
                            font.pixelSize: Math.max(10, root.uiTheme.baseFontSizePx - 2)
                        }
                        HoverHandler { id: recentBadgeHover }
                        ToolTip.visible: recentBadgeHover.hovered && String(model.recentTip || "") !== ""
                        ToolTip.delay: 300
                        ToolTip.text: String(model.recentTip || "")
                    }
                    Label {
                        id: recentTimeLabel
                        Layout.fillWidth: true
                        Layout.alignment: Qt.AlignVCenter
                        text: root.uiRevision >= 0 && Number(model.recentAt || 0) > 0
                            ? section.recentTimeText(Number(model.recentAt)) : ""
                        color: root.mutedTextColor
                        font.pixelSize: Math.max(10, root.uiTheme.baseFontSizePx - 2)
                        Accessible.role: Accessible.StaticText
                        Accessible.name: root.uiRevision >= 0
                            ? recentBadgeLabel.text + ", " + text
                                + (String(model.recentTip || "") !== "" ? ". " + String(model.recentTip) : "")
                            : ""
                    }
                }
                // App-authored rule badge. A rule NetRuleRouter added on the
                // user's behalf must not look like one they typed, and must
                // say what it is for: the badge marks it, the line next to it
                // names the site and the reason. Rendered only when the
                // service annotated the row (originReason non-empty); the row
                // is otherwise an ordinary rule — editable, disableable and
                // deletable like any other.
                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: 28
                    spacing: root.uiTheme.spacingSm
                    visible: String(model.originReason || "") !== ""
                    Rectangle {
                        id: originBadge
                        // The site the rule was added for. Empty only for a
                        // hand-edited provenance comment; the tray's wording
                        // for the same unknown-site case is reused verbatim.
                        readonly property string anchorHost: {
                            var a = String(model.originAnchor || "")
                            if (a !== "") return a
                            return root.uiRevision >= 0
                                ? root.tr("tray.auto-rules.site-fallback",
                                    "a site you use")
                                : ""
                        }
                        Layout.alignment: Qt.AlignVCenter
                        radius: root.uiTheme.radiusSm
                        color: root.uiTheme.colorAccent
                        opacity: model.enabled ? 0.9 : 0.5
                        implicitWidth: originBadgeLabel.implicitWidth
                            + root.uiTheme.spacingSm * 2
                        implicitHeight: originBadgeLabel.implicitHeight
                            + root.uiTheme.spacingXxs * 2
                        Label {
                            id: originBadgeLabel
                            anchors.centerIn: parent
                            text: root.uiRevision >= 0
                                ? root.tr("rules.auto-origin.badge", "Added for you")
                                : ""
                            color: root.uiTheme.colorOnAccent
                            font.pixelSize: Math.max(10,
                                root.uiTheme.baseFontSizePx - 2)
                            font.bold: true
                        }
                        HoverHandler { id: originBadgeHover }
                        ToolTip.visible: originBadgeHover.hovered
                        ToolTip.delay: 300
                        ToolTip.text: {
                            if (root.uiRevision < 0) return ""
                            return root.tr("rules.auto-origin.tooltip",
                                "NetRuleRouter added this rule for {site} on {date}. You can turn it off or delete it like any rule of your own.")
                                .replace("{site}", originBadge.anchorHost)
                                .replace("{date}", String(model.originAdded || ""))
                        }
                    }
                    // Why it was added, in the user's language. Backend slug →
                    // `rules.auto-origin.<slug>`; an unknown slug from a newer
                    // build falls back to the slug itself rather than showing
                    // nothing.
                    Label {
                        Layout.fillWidth: true
                        Layout.alignment: Qt.AlignVCenter
                        elide: Text.ElideRight
                        color: root.mutedTextColor
                        font.pixelSize: Math.max(10, root.uiTheme.baseFontSizePx - 2)
                        opacity: model.enabled ? 1.0 : 0.6
                        text: {
                            if (root.uiRevision < 0) return ""
                            var slug = String(model.originReason || "")
                            if (slug === "") return ""
                            return root.tr("rules.auto-origin." + slug, slug)
                                .replace("{site}", originBadge.anchorHost)
                        }
                    }
                }
                // Read-only OS hosts-file override badge.
                // The OS hosts file resolves this hostname BEFORE NRR sees
                // any traffic, so NRR cannot override it — this is purely
                // informational. Rendered only when the service annotated
                // the row (hostsOverrideIp non-empty). Blocking (loopback/
                // unspecified) → danger colour; a real redirect → accent.
                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: 28
                    visible: String(model.hostsOverrideIp || "") !== ""
                    Rectangle {
                        id: hostsBadge
                        readonly property bool blocking: !!model.hostsOverrideBlocking
                        Layout.alignment: Qt.AlignVCenter
                        radius: root.uiTheme.radiusSm
                        color: hostsBadge.blocking
                            ? root.uiTheme.colorDanger
                            : root.uiTheme.colorAccent
                        opacity: model.enabled ? 0.9 : 0.5
                        implicitWidth: hostsBadgeLabel.implicitWidth
                            + root.uiTheme.spacingSm * 2
                        implicitHeight: hostsBadgeLabel.implicitHeight
                            + root.uiTheme.spacingXxs * 2
                        Label {
                            id: hostsBadgeLabel
                            anchors.centerIn: parent
                            text: {
                                if (root.uiRevision < 0) return ""
                                return hostsBadge.blocking
                                    ? root.tr("rules.hosts-override.blocked",
                                        "Blocked in hosts")
                                    : root.tr("rules.hosts-override.redirected",
                                        "Redirected by system → {ip}")
                                        .replace("{ip}",
                                            String(model.hostsOverrideIp || ""))
                            }
                            color: root.uiTheme.colorOnAccent
                            font.pixelSize: Math.max(10,
                                root.uiTheme.baseFontSizePx - 2)
                            font.bold: true
                        }
                        HoverHandler { id: hostsBadgeHover }
                        ToolTip.visible: hostsBadgeHover.hovered
                        ToolTip.delay: 300
                        ToolTip.text: root.tr("rules.hosts-override.tooltip",
                            "The operating system's hosts file resolves this hostname before NetRuleRouter sees any traffic, so NetRuleRouter cannot override it. Edit the OS hosts file to change this.")
                    }
                    Item { Layout.fillWidth: true }
                }
                // What an application rule is currently holding. Shown
                // because a route cannot be scoped to a process: every one of
                // these addresses travels the additional link for the whole
                // computer, which is how an unrelated site can end up there.
                RowLayout {
                    id: pinnedRow
                    Layout.fillWidth: true
                    Layout.leftMargin: 28
                    visible: (model.pinnedCount || 0) > 0
                    // A click opens the list in place: hover alone hides it
                    // from touch, keyboard and screen-reader users.
                    property bool listOpen: false
                    Rectangle {
                        id: pinnedBadge
                        Layout.alignment: Qt.AlignVCenter
                        radius: root.uiTheme.radiusSm
                        color: "transparent"
                        border.width: 1
                        border.color: root.uiTheme.colorAccent
                        opacity: model.enabled ? 0.9 : 0.5
                        implicitWidth: pinnedBadgeLabel.implicitWidth
                            + root.uiTheme.spacingSm * 2
                        implicitHeight: pinnedBadgeLabel.implicitHeight
                            + root.uiTheme.spacingXxs * 2
                        Label {
                            id: pinnedBadgeLabel
                            anchors.centerIn: parent
                            text: root.uiRevision >= 0
                                ? root.tr("rules.app-pins.badge",
                                    "holds {count} addresses")
                                    .replace("{count}",
                                        String(model.pinnedCount || 0))
                                : ""
                            color: root.uiTheme.colorAccent
                            font.pixelSize: Math.max(10,
                                root.uiTheme.baseFontSizePx - 2)
                        }
                        HoverHandler {
                            id: pinnedBadgeHover
                            cursorShape: Qt.PointingHandCursor
                        }
                        TapHandler {
                            onTapped: pinnedRow.listOpen = !pinnedRow.listOpen
                        }
                        Accessible.role: Accessible.Button
                        Accessible.name: pinnedBadgeLabel.text
                        Accessible.description: ToolTip.text
                        Accessible.onPressAction: pinnedRow.listOpen = !pinnedRow.listOpen
                        ToolTip.visible: pinnedBadgeHover.hovered
                        ToolTip.delay: 300
                        ToolTip.text: root.tr("rules.app-pins.tooltip",
                            "These are the addresses this application has been seen using, and they now travel the additional connection for EVERY program on this computer — a route cannot be told which process it is for. An address another program starts using is given back to the main connection automatically.")
                            + "\n" + String(model.pinnedSample || "")
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: pinnedRow.listOpen
                        text: String(model.pinnedSample || "")
                        color: root.mutedTextColor
                        wrapMode: Text.WrapAnywhere
                        textFormat: Text.PlainText
                        font.pixelSize: Math.max(10,
                            root.uiTheme.baseFontSizePx - 2)
                    }
                    Item {
                        Layout.fillWidth: true
                        visible: !pinnedRow.listOpen
                    }
                }
            }
        }
    }
    }

    // «Recent»: rules that left the set during the period, greyed, with when
    // they went and «Вернуть», which puts the rule back as it was.
    ColumnLayout {
        id: recentDeletedGroup
        Layout.fillWidth: true
        visible: section.filterRecent && section.recentDeleted.length > 0
        spacing: root.uiTheme.spacingXxs
        Label {
            Layout.fillWidth: true
            text: root.uiRevision >= 0 ? root.tr("rules.recent.deleted-title", "Deleted") : ""
            color: root.mutedTextColor
            font.bold: true
            Accessible.role: Accessible.Heading
            Accessible.name: text
        }
        ListView {
            id: recentDeletedList
            Layout.fillWidth: true
            Layout.preferredHeight: Math.min(contentHeight, 220)
            clip: true
            model: section.recentDeleted
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
            delegate: RowLayout {
                id: deletedEntry
                required property var modelData
                width: ListView.view ? ListView.view.width : 0
                spacing: root.uiTheme.spacingMd
                opacity: 0.6
                Label {
                    Layout.preferredWidth: section.colTypeWidth
                    text: root.uiRevision >= 0 ? root.ruleTypeLabel(deletedEntry.modelData.row.ruleType) : ""
                    color: root.mutedTextColor
                    elide: Text.ElideRight
                }
                Label {
                    Layout.preferredWidth: section.colMatchWidth
                    text: Pure.displayText(deletedEntry.modelData.row.matchValue)
                    textFormat: Text.PlainText
                    color: root.mutedTextColor
                    elide: Text.ElideRight
                }
                Label {
                    Layout.preferredWidth: section.colRouteWidth
                    text: root.uiRevision >= 0
                        ? root.routeLabel(String(deletedEntry.modelData.row.targetRoute || ""))
                            + (deletedEntry.modelData.row.enabled === false
                                ? ", " + root.tr("rules.recent.was-off", "switched off") : "")
                        : ""
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                }
                Label {
                    Layout.fillWidth: true
                    text: root.uiRevision >= 0
                        ? root.tr("rules.recent.deleted-at", "deleted {time}")
                            .replace("{time}", section.recentTimeText(deletedEntry.modelData.at))
                        : ""
                    color: root.mutedTextColor
                    elide: Text.ElideRight
                }
                ThemedButton {
                    theme: root.uiTheme
                    readonly property bool restorable: section.modelRevision >= 0
                        && section.recentRestorable(deletedEntry.modelData)
                    enabled: restorable
                    text: root.uiRevision >= 0 ? root.tr("rules.recent.restore", "Restore") : ""
                    Accessible.name: root.uiRevision >= 0
                        ? text + ": " + Pure.displayText(deletedEntry.modelData.row.matchValue) : ""
                    Accessible.description: ToolTip.text
                    ToolTip.visible: hovered
                    ToolTip.delay: 400
                    ToolTip.text: root.uiRevision >= 0
                        ? (restorable
                            ? root.tr("rules.recent.restore-tooltip",
                                "Put the rule back with the connection, switch and note it had.")
                            : root.tr("rules.recent.restore-present",
                                "A rule with this type and value is already in the list."))
                        : ""
                    onClicked: section.restoreRecentDeleted(deletedEntry.modelData)
                }
            }
        }
    }
}
