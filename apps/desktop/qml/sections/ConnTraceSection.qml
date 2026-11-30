import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import QtQuick.Window 2.15
import "../components"
import "../lib/pure.js" as Pure
import "../lib/plurals.js" as Plurals

// Live connection trace. Its state lives here, so the Loader keeps the section
// resident once opened: the list survives a trip to Rules and back, while the
// poll stops whenever the section is not on screen.
ScrollView {
    id: section
    property var root
    clip: true
    Layout.fillWidth: true
    Layout.fillHeight: true
    contentWidth: availableWidth

    Component.onCompleted: section._loadConnTraceEntries(true)
    // Coming back catches up on what arrived while the poll was paused.
    onVisibleChanged: if (visible) section._refreshConnTraceHead()

    // Own table geometry, so a change here cannot resize the cache table.
    readonly property int _renderCap: 400
    readonly property int _listMaxHeight: 460
    readonly property int _listLineHeight:
        Math.max(20, Math.round(root.uiTheme.baseFontSizePx * 1.7))
    // Sort for this table's columns only.
    function _sortKey(col, e) {
        if (col === "process") return String((e && e.process) || "")
        if (col === "remote") return String((e && e.remote) || "")
        if (col === "egress") return section._connEgressLabel(e && e.egress_role)
        if (col === "verdict") return section._connVerdictLabel(e && e.verdict)
        return ""
    }
    function _sortRows(list, table, col, dir) {
        if (!col || !dir) return list
        var arr = list.slice()
        arr.sort(function(a, b) {
            var va = String(section._sortKey(col, a)).toLowerCase()
            var vb = String(section._sortKey(col, b)).toLowerCase()
            return (va < vb ? -1 : (va > vb ? 1 : 0)) * dir
        })
        return arr
    }

    property string _connSortCol: ""
    property int _connSortDir: 1

    // Numeric/chronological columns compare as numbers; every other column
    // compares the displayed (localized) label case-insensitively.
    function _toggleConnSort(col) {
        if (section._connSortCol === col)
            section._connSortDir = -section._connSortDir
        else { section._connSortCol = col; section._connSortDir = 1 }
    }
    // " ▲" (ascending) / " ▼" (descending) suffix appended to the active sort
    // column header, "" otherwise. Glyphs are plain UTF-8 (file already holds
    // em-dashes); no locale keys needed for the sort indicator.
    function _connSortArrow(col) {
        if (section._connSortCol !== col) return ""
        return section._connSortDir < 0 ? " ▼" : " ▲"
    }

    // Per-row lowercase search blob, computed ONCE and cached on
    // the entry object. The `_cacheFiltered` binding re-runs on every page-append
    // during a drain; without the cache each recompute rebuilt this string per row
    // (2× new Date + 2× tr + join) → O(pages × rows) heavy work that froze the form
    // on a cache-miss search. With the cache each recompute is a cheap indexOf.
    function _connRowsTsv() {
        var list = section._connFiltered
        var lines = []
        for (var i = 0; i < list.length; i++)
            lines.push(section._connRowTsv(list[i] || {}))
        return lines.join("\n")
    }

    // `reset === true` → clear and pull the first page; `false` → append the
    // next page via the offset cursor echoed back by the previous response.
    property var _connTraceEntries: []
    property string _connTraceCursor: ""
    // Bumped by every reset: a page answered for an earlier list is dropped,
    // or it would be appended to the new one and start a second drain.
    property int _connLoadGeneration: 0
    property bool _connTraceLoading: false
    property bool _connTraceShown: false
    // Auto-refresh state. The observer is NOT on the data path: the panel pulls
    // a snapshot on a timer, it never receives an event per packet.
    property bool _connAutoRefresh: true
    property double _connLastRefreshMs: 0
    // Ticks once a second so the "updated N s ago" label re-evaluates — a
    // binding over Date.now() alone never invalidates itself.
    property int _connClockRev: 0
    // False only when the service reports no running observation source, so an
    // empty table can say which silence it is.
    property bool _connObserverActive: true
    // False when the user switched the GUI trace off in Settings: the page is
    // empty by request, and the panel says so instead of blaming the service.
    property bool _connGuiStreamEnabled: true
    // "now" reads the live ring; "history" what the service kept for the
    // chosen period, one row per program and destination. Session-scoped,
    // like the view filters below.
    property string _connMode: "now"
    readonly property bool _connIsHistory: _connMode === "history"
    property string _connHistoryPeriod: "hour"
    property bool _connHistoryEnabled: true
    property bool _connHistoryAvailable: true
    property double _connHistoryRemoved: 0
    property double _connHistorySkipped: 0
    function _connHistoryFromMs(period) {
        var now = new Date()
        if (period === "today")
            return new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime()
        if (period === "week")
            return now.getTime() - 7 * 86400000
        return now.getTime() - 3600000
    }
    // A kept row in the live row's shape, so search, sort, grouping and the
    // row menu read it the way they read a live one.
    function _connRowFromHistory(h) {
        var host = String((h && h.host) || "")
        return {
            "process": String((h && h.process) || "?"),
            "process_path": String((h && h["process-path"]) || ""),
            "remote": String((h && h["remote-ip"]) || ""),
            "remote_hosts": host !== "" ? [host] : [],
            "egress_role": String((h && h.route) || ""),
            "verdict": String((h && h.verdict) || ""),
            "blocked_by": String((h && h["blocked-by"]) || ""),
            "block_reason": String((h && h["block-reason"]) || ""),
            "observed_at_ms": Number((h && h["last-seen-ms"]) || 0),
            "_first_seen_ms": Number((h && h["first-seen-ms"]) || 0),
            "_attempts": Number((h && h.attempts) || 0),
            "_history": true
        }
    }
    function _setConnMode(mode, period) {
        if (mode === section._connMode && period === section._connHistoryPeriod)
            return
        section._connMode = mode
        section._connHistoryPeriod = period
        section._clearConnSelection()
        section._loadConnTraceEntries(true)
    }
    function _loadConnHistory(reset) {
        if (!root.rpc || typeof root.rpc.rpcConnHistoryList !== "function") {
            section._connTraceError = root.tr("diag.conn-trace.entries-bridge-unavailable",
                "Service bridge not connected — connection trace unavailable")
            section._connTraceShown = true
            return
        }
        if (reset) {
            section._connTraceEntries = []
            section._connTraceCursor = ""
            section._connLoadGeneration++
        }
        var generation = section._connLoadGeneration
        var pagination = { "page_size": 200 }
        if (!reset && section._connTraceCursor !== "")
            pagination["cursor"] = section._connTraceCursor
        var corr = root.rpc.rpcConnHistoryList({
            "from-unix-ms": Math.floor(section._connHistoryFromMs(section._connHistoryPeriod)),
            "pagination": pagination
        })
        section._connTraceShown = true
        if (corr === "") {
            section._connTraceError = root.tr("diag.conn-trace.entries-bridge-unavailable",
                "Service bridge not connected — connection trace unavailable")
            return
        }
        section._connTraceLoading = true
        section._connTraceError = ""
        var mode = section._connMode
        var period = section._connHistoryPeriod
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            // A switch or reload made while this page travelled owns the list now.
            if (generation !== section._connLoadGeneration
                    || mode !== section._connMode || period !== section._connHistoryPeriod)
                return
            section._connTraceLoading = false
            if (!ok) {
                section._connTraceError = root.tr("diag.conn-history.load-failed",
                    "Failed to load the connection history: ")
                    + ((typeof root.ipcErrorLabel === "function")
                        ? root.ipcErrorLabel(String(errorCode || "unknown"))
                        : String(errorCode || "unknown"))
                return
            }
            section._connHistoryEnabled = (payload && payload.enabled) !== false
            section._connHistoryAvailable = (payload && payload.available) !== false
            section._connHistoryRemoved = Number((payload && payload.removed) || 0)
            section._connHistorySkipped = Number((payload && payload.skipped) || 0)
            section._connLastRefreshMs = Date.now()
            var page = (payload && payload.page) || {}
            var items = page.items || []
            var merged = section._connTraceEntries.slice()
            for (var i = 0; i < items.length; i++)
                merged.push(section._connRowFromHistory(items[i]))
            section._connTraceEntries = merged
            var nc = page.next_cursor
            section._connTraceCursor =
                (nc === undefined || nc === null) ? "" : String(nc)
            if (section._connTraceCursor !== ""
                    && section._connTraceEntries.length < section._connTraceDrainCap)
                section._loadConnHistory(false)
        })
    }
    // Client-side retention of the merged list, matching the service ring.
    readonly property int _connTraceRingCap: 1000
    // Direct row selection for the table (mirror of the cache twin). Selection holds the row objects by reference; synthetic group
    // headers (`_isGroupHeader`) are never selectable. Copy/count/highlight filter
    // against the live `_connGroupedModel`, so a stale reference clears itself when
    // the model rebuilds. `_connSelAnchor` indexes into `_connGroupedModel`.
    property var _connSel: []
    property int _connSelAnchor: -1
    property int _connSelRev: 0
    function _connRowSelected(e) {
        return section._connSelRev >= 0 && e !== undefined
            && section._connSel.indexOf(e) !== -1
    }
    function _connSelectedCount() {
        var model = section._connGroupedModel
        var n = 0
        for (var i = 0; section._connSelRev >= 0 && i < model.length; i++) {
            var e = model[i]
            if (e !== undefined && !e._isGroupHeader
                    && section._connSel.indexOf(e) !== -1) n++
        }
        return n
    }
    function _selectConnRow(index, e, ctrl, shift) {
        var model = section._connGroupedModel
        if (shift && section._connSelAnchor >= 0
                && section._connSelAnchor < model.length) {
            var lo = Math.min(section._connSelAnchor, index)
            var hi = Math.max(section._connSelAnchor, index)
            var next = ctrl ? section._connSel.slice() : []
            for (var i = lo; i <= hi; i++) {
                var it = model[i]
                if (it !== undefined && !it._isGroupHeader
                        && next.indexOf(it) === -1) next.push(it)
            }
            section._connSel = next
        } else if (ctrl) {
            var arr = section._connSel.slice()
            var at = arr.indexOf(e)
            if (at === -1) arr.push(e); else arr.splice(at, 1)
            section._connSel = arr
            section._connSelAnchor = index
        } else {
            section._connSel = [e]
            section._connSelAnchor = index
        }
        section._connSelRev++
    }
    function _clearConnSelection() {
        section._connSel = []
        section._connSelAnchor = -1
        section._connSelRev++
    }
    // TSV for one connection row — the SAME column layout as `_connRowsTsv` and
    // the per-row right-click copy. Shared so the delegate, "Copy row" and
    // "Copy selected" all emit identical lines.
    function _connRowTsv(e) {
        return String((e && e.process) || "") + "\t"
            + String((e && e.process_path) || "") + "\t"
            + String((e && e.remote) || "") + "\t"
            + section._connEgressLabel(e && e.egress_role) + "\t"
            + section._connVerdictLabel(e && e.verdict) + "\t"
            + section._connProtoLabel(e && e.proto) + "\t"
            + String((e && e.local) || "") + "\t"
            + Pure.formatTimestamp(e && e.observed_at_ms) + "\t"
            + section._connRemoteHosts(e).join(" ")
    }
    function _copyConnSelected() {
        var model = section._connGroupedModel
        var lines = []
        for (var i = 0; i < model.length; i++) {
            var e = model[i]
            if (e !== undefined && !e._isGroupHeader
                    && section._connSel.indexOf(e) !== -1)
                lines.push(section._connRowTsv(e))
        }
        if (lines.length > 0)
            root.copyToClipboard(lines.join("\n"))
    }
    property string _connTraceError: ""
    property string _connTraceFilter: ""
    // View-only trace filters. SESSION-SCOPED ON PURPOSE: they change what the
    // viewer shows, not what is observed or enforced, and persisting them would
    // mean a new UiPreferences field on the Rust side. They reset to these
    // defaults on every launch.
    //
    // Both default to OFF so the first thing the user sees is the signal —
    // internet-bound traffic that was actually allowed out. Blocked rows are
    // usually foreign firewall/AV drops (see the verdict note) and LAN/loopback
    // rows never leave the machine, so neither says anything about routing.
    property bool _connShowBlocked: false
    property bool _connShowLocal: false
    // Narrow the list to IPv6. The family is observed but not yet routed by
    // rules, so this is how a user sees what currently travels outside policy.
    property bool _connOnlyIpv6: false
    // Single cached filtered view (see _cacheFiltered). The view filters run
    // BEFORE the text search so the search counts match what is on screen; both
    // toggles are read as binding arguments, which registers the dependency.
    // A connection held while its address was being learned, then sent over the
    // additional route, is listed as the one that went through and says it was
    // held first (`Pure.connTraceLearnedRoutes`, the terminal's fold too). A
    // hold nothing followed stays a block. Kept history is per hour: not folded.
    function _foldConnLearned(entries) {
        var pairs = Pure.connTraceLearnedRoutes(entries)
        var held = {}
        var heldAt = {}
        for (var p = 0; p < pairs.length; p++) {
            held[pairs[p].held] = true
            var t = Number(entries[pairs[p].held].observed_at_ms)
            var at = heldAt[pairs[p].routed]
            if (at === undefined || t < at) heldAt[pairs[p].routed] = t
        }
        var out = []
        for (var i = 0; i < entries.length; i++) {
            if (held[i] === true) continue
            var e = entries[i]
            if (e) e._held_at_ms = heldAt[i] !== undefined ? heldAt[i] : 0
            out.push(e)
        }
        return out
    }
    property var _connFolded: _connIsHistory ? _connTraceEntries
        : _foldConnLearned(_connTraceEntries)
    property var _connFiltered: _sortRows(
        _filterConnTraceEntries(
            _applyConnViewFilters(_connFolded, _connShowBlocked, _connShowLocal,
                                  _connOnlyIpv6),
            _connTraceFilter),
        "conn", _connSortCol, _connSortDir)
    // Cap the filter-driven page drain (mirror of _cacheDrainCap).
    // The trace ring holds ≤1000, so this is a safety bound, not a truncation in
    // practice; it also documents parity with the cache path.
    readonly property int _connTraceDrainCap: 2000
    // Render at most this many rows in the non-virtualized
    // Repeaters. A broad match (e.g. a single common letter) could otherwise
    // instantiate thousands of complex delegates synchronously and freeze the UI.
    // Copy-all-shown and the counts still use the FULL filtered list.
    property var _connRendered: (_connFiltered.length > _renderCap)
        ? _connFiltered.slice(0, _renderCap) : _connFiltered
    // Grouping of the trace: none, by program (the default) or by program
    // folder, remembered in the preferences. Each group's rows follow a
    // synthetic header item (`_isGroupHeader: true`); which rows form a group
    // and in what order is `Pure.connTraceGroups`, the terminal's grouping too.
    // The flattened output is still capped at `_renderCap`. A string binding
    // over the wholesale-replaced `prefs` notifies only on a real change.
    readonly property string _connGroupBy:
        Pure.connTraceGroupingOrDefault(root.prefs.connTraceGroupBy)
    function _setConnGroupBy(slug) {
        if (slug === section._connGroupBy) return
        section._clearConnSelection()
        root.commitPrefs({ connTraceGroupBy: slug })
    }
    function _connGroupByLabel(slug) {
        if (slug === "none") return root.tr("diag.conn-trace.group-none", "No grouping")
        if (slug === "folder") return root.tr("diag.conn-trace.group-folder", "By folder")
        return root.tr("diag.conn-trace.group-program", "By program")
    }
    function _connCountText(n) {
        return Plurals.counted(root.tr, "diag.conn-trace.group-connections.", n,
            "{count} connection", "{count} connections")
    }
    // Header text of a group: the program or the folder, and its counts.
    function _connGroupHeaderText(h) {
        var count = Number((h && h._count) || 0)
        if (h && h._groupKind === "program")
            return Pure.displayText(h._groupLabel || "—") + "  ·  " + _connCountText(count)
        var label = (h && h._groupKind === "folder")
            ? Pure.displayText(h._groupLabel)
            : root.tr("diag.conn-trace.group-no-path", "Programs without a known path")
        var programs = Number((h && h._programs) || 0)
        return label + "  ·  " + Plurals.counted(root.tr, "diag.conn-trace.group-programs.",
            programs, "{count} program", "{count} programs")
            + "  ·  " + _connCountText(count)
    }
    // The existing rule window, filled with the folder and every folder below it.
    function _ruleForConnFolder(value) {
        section._ruleFromConnRow("application", value)
    }
    // Per-group expansion state, mirroring the cache table's per-host
    // expansion (`root.diagCacheExpanded`). Multi-row groups start COLLAPSED: a
    // raw trace is hundreds of rows across a handful of processes, and the
    // header row alone answers "who is talking, and how much". Lives on `root`
    // so it survives switching tabs. `diagConnGroupExpandRev` is bumped on
    // every toggle so bindings that read it via `_isConnGroupExpanded`
    // re-evaluate — a plain object mutation is not tracked.
    function _toggleConnGroupExpand(key) {
        var k = String(key || "")
        if (k === "") return
        if (root.diagConnGroupExpanded[k])
            delete root.diagConnGroupExpanded[k]
        else
            root.diagConnGroupExpanded[k] = true
        root.diagConnGroupExpandRev++
        // A collapsed group's rows leave the model; drop the selection so
        // "Copy selected" can never emit rows the user cannot see.
        section._clearConnSelection()
    }
    function _isConnGroupExpanded(key) {
        return root.diagConnGroupExpandRev >= 0
            && root.diagConnGroupExpanded[String(key || "")] === true
    }
    // One pass over the filtered rows produces everything the table needs: the
    // flattened display list, the number of matches the render cap kept out of
    // reach, and the viewport-height estimate. Kept in a SINGLE binding so the
    // three can never disagree and the grouping runs once per change.
    property var _connGroupedBuild: {
        var lineH = section._listLineHeight
        var groups = _connGroupBy === "none" ? []
            : Pure.connTraceGroups(_connFiltered, _connGroupBy,
                String((root.platformProfile && root.platformProfile.os) || ""))
        if (groups.length === 0) {
            var flatHeight = 0
            for (var f = 0; f < _connRendered.length; f++)
                flatHeight += section._connRowHeight(_connRendered[f], lineH)
            return {
                "rows": _connRendered,
                "dropped": _connFiltered.length - _connRendered.length,
                "height": flatHeight
            }
        }
        var out = []
        var dropped = 0
        var height = 0
        for (var g = 0; g < groups.length; g++) {
            var group = groups[g]
            var rows = group.rows.map(function(i) { return _connFiltered[i] })
            // Past the cap nothing further can be shown, but keep walking so the
            // truncation notice reports the real total instead of stopping short.
            if (out.length >= _renderCap) { dropped += rows.length; continue }
            // A program seen once has nothing to collapse: the row alone.
            if (!group.header) {
                out.push(rows[0])
                height += section._connRowHeight(rows[0], lineH)
                continue
            }
            out.push({ "_isGroupHeader": true, "_groupKey": group.key,
                       "_groupKind": group.kind, "_groupLabel": group.label,
                       "_groupRule": group.ruleValue || "", "_count": rows.length,
                       "_programs": group.programs })
            // A folder header carries its rule button, taller than the line.
            height += group.ruleValue ? Math.max(lineH, 28) + root.uiTheme.spacingXs * 2
                : lineH + root.uiTheme.spacingXs
            if (!section._isConnGroupExpanded(group.key)) continue
            var r = 0
            for (; r < rows.length && out.length < _renderCap; r++) {
                out.push(rows[r])
                height += section._connRowHeight(rows[r], lineH)
            }
            // Rows a collapsed group hides are one click away; rows the cap cut
            // off are not — only the latter count as truncation.
            dropped += rows.length - r
        }
        return { "rows": out, "dropped": dropped, "height": height }
    }
    property var _connGroupedModel: _connGroupedBuild.rows
    // Matches the render cap kept off screen entirely (see `_connGroupedBuild`).
    readonly property int _connDroppedByCap: Number(_connGroupedBuild.dropped || 0)

    function _connEgressLabel(slug) {
        return root.tr("diag.conn-trace.egress." + String(slug || ""), String(slug || ""))
    }
    function _connVerdictLabel(slug) {
        return root.tr("diag.conn-trace.verdict." + String(slug || ""), String(slug || ""))
    }
    function _connProtoLabel(slug) {
        return root.tr("diag.conn-trace.proto." + String(slug || ""), String(slug || ""))
    }
    // Names the service saw the remote address answered for, newest first.
    function _connRemoteHosts(e) {
        var hosts = e && e.remote_hosts
        return Array.isArray(hosts) ? hosts : []
    }
    function _connRemoteHostCount(e) {
        return Math.max(Number((e && e.remote_host_count) || 0),
                        section._connRemoteHosts(e).length)
    }
    function _connRemoteIsFake(e) {
        return !!(e && e.remote_fake_ip === true)
    }
    // "address · name (+N)". When it does not fit `width`, the name loses
    // leading labels behind "*." until it does, but never past "*." + its
    // registrable domain (sent by the service); beyond that the Label elides.
    function _connRemoteCellText(e, fm, width) {
        var addr = String((e && e.remote) || "—")
        var hosts = section._connRemoteHosts(e)
        if (hosts.length === 0)
            return section._connRemoteIsFake(e)
                ? addr + " · " + root.tr("diag.conn-trace.fake-ip", "fake-IP") : addr
        var others = section._connRemoteHostCount(e) - 1
        var compose = function(name) {
            return addr + " · " + (others > 0
                ? root.tr("diag.conn-trace.remote-host-others", "%1 (+%2)")
                    .arg(name).arg(others)
                : name)
        }
        var name = Pure.displayText(hosts[0])
        var text = compose(name)
        if (!fm || width <= 0 || fm.advanceWidth(text) <= width)
            return text
        var labels = name.split(".")
        var floor = String((e && e.remote_host_floor) || "")
        var tail = "." + floor.toLowerCase()
        // A floor that is not this name's own tail is ignored, not trusted.
        var floorLabels = (floor !== ""
                && ("." + name.toLowerCase()).slice(-tail.length) === tail)
            ? floor.split(".").length : labels.length
        for (var k = 1; k <= labels.length - floorLabels; k++) {
            text = compose("*." + labels.slice(k).join("."))
            if (fm.advanceWidth(text) <= width)
                break
        }
        return text
    }
    function _connRemoteTip(e) {
        var hosts = section._connRemoteHosts(e)
        var fake = section._connRemoteIsFake(e)
        if (hosts.length === 0)
            return fake ? root.tr("diag.conn-trace.fake-ip-recycled-tip",
                "A virtual (fake-IP) address. The name it stood for is no longer in the pool.")
                : ""
        return (fake ? root.tr("diag.conn-trace.via-fake-ip",
                "Via fake-IP: a virtual address the service gave this name.") + "\n" : "")
            + root.tr("diag.conn-trace.remote-hosts-tip",
                "Names this address was answered for (%1):")
                .arg(section._connRemoteHostCount(e))
            + "\n" + hosts.map(function (h) { return Pure.displayText(h) }).join("\n")
    }
    // Address and name share one line, so every data row is two lines.
    function _connRowHeight(e, lineH) {
        return (e && e._held_at_ms > 0) ? 3 * lineH : 2 * lineH
    }
    // The Remote column grows with the window: it now carries the name too.
    readonly property int _connRemoteColWidth:
        Math.max(150, Math.min(400, Math.round(section.availableWidth * 0.36)))
    // The Verdict column fits its longest label in the current language.
    readonly property int _connVerdictColWidth:
        Math.max(180, Math.ceil(connVerdictProbe.implicitWidth) + 8)

    // Per-row lowercase search blob (see _cacheRowBlob).
    function _connRowBlob(e) {
        if (e && e._blob !== undefined) return e._blob
        var b = [
            String((e && e.process) || ""),
            section._connProtoLabel(e && e.proto),
            String((e && e.local) || ""),
            String((e && e.remote) || ""),
            section._connRemoteHosts(e).join(" "),
            section._connRemoteIsFake(e) ? root.tr("diag.conn-trace.fake-ip", "fake-IP") : "",
            section._connEgressLabel(e && e.egress_role),
            section._connVerdictLabel(e && e.verdict),
            Pure.formatTimestamp(e && e.observed_at_ms)
        ].join(" ").toLowerCase()
        if (e) e._blob = b
        return b
    }

    // Any verdict slug in the "block" family counts as a block — the wire slug is
    // `block`, and the delegate additionally splits it by `blocked_by`, so match
    // on the prefix rather than a single literal.
    function _connVerdictIsBlock(slug) {
        return String(slug || "").indexOf("block") === 0
    }

    // View-only row filters driven by the two checkboxes above the table. Both
    // arguments are passed in (not read off `section`) so the caller's binding
    // registers them as dependencies.
    function _applyConnViewFilters(entries, showBlocked, showLocal, onlyIpv6) {
        if (showBlocked && showLocal && !onlyIpv6) return entries
        var out = []
        for (var i = 0; i < entries.length; i++) {
            var e = entries[i] || {}
            if (!showBlocked && section._connVerdictIsBlock(e.verdict)) continue
            if (!showLocal && Pure.isNonInternetAddress(e.remote)) continue
            if (onlyIpv6 && !Pure.isIpv6Endpoint(e.remote)) continue
            out.push(e)
        }
        return out
    }

    // All-field client-side filter (process, proto, local, remote, egress,
    // verdict, timestamp). Same reactive-argument shape as _filterCacheEntries.
    function _filterConnTraceEntries(entries, query) {
        var q = String(query || "").trim().toLowerCase()
        if (q === "") return entries
        var out = []
        for (var i = 0; i < entries.length; i++) {
            var e = entries[i] || {}
            if (section._connRowBlob(e).indexOf(q) !== -1) out.push(e)
        }
        return out
    }

    function _loadConnTraceEntries(reset) {
        if (section._connIsHistory) {
            section._loadConnHistory(reset)
            return
        }
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcConnTraceEntriesList !== "function") {
            section._connTraceError = root.tr("diag.conn-trace.entries-bridge-unavailable",
                "Service bridge not connected — connection trace unavailable")
            section._connTraceShown = true
            return
        }
        if (reset) {
            section._connTraceEntries = []
            section._connTraceCursor = ""
            section._connLoadGeneration++
        }
        var generation = section._connLoadGeneration
        section._connTraceShown = true
        section._connTraceLoading = true
        section._connTraceError = ""
        var cursor = reset ? "" : section._connTraceCursor
        // Request the max page (200) so the ≤1000-entry ring loads in
        // ≤5 pages via a one-time OPEN drain (below), not the old per-keystroke drain
        // that rebuilt the render model on every append and froze the view.
        var corr = nrrNativeBridge.rpcConnTraceEntriesList(cursor, 200)
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            if (section._connIsHistory || generation !== section._connLoadGeneration)
                return
            section._connTraceLoading = false
            if (!ok) {
                section._connTraceError = root.tr("diag.conn-trace.entries-failed",
                    "Failed to load connection trace: ")
                    + ((typeof root.ipcErrorLabel === "function")
                        ? root.ipcErrorLabel(String(errorCode || "unknown"))
                        : String(errorCode || "unknown"))
                return
            }
            var page = (payload && payload.page) || {}
            var items = page.items || []
            section._connObserverActive =
                (payload && payload["observer-active"]) !== false
            section._connGuiStreamEnabled =
                (payload && payload["gui-stream-enabled"]) !== false
            section._connLastRefreshMs = Date.now()
            var merged = section._connTraceEntries.slice()
            for (var i = 0; i < items.length; i++)
                merged.push(items[i])
            section._connTraceEntries = merged
            var nc = page.next_cursor
            section._connTraceCursor =
                (nc === undefined || nc === null) ? "" : String(nc)
            // ONE-TIME open drain: load the rest of the ≤1000-entry
            // ring (≤5 pages of 200) so the client filter covers the whole ring.
            // Unlike the old code this is NOT gated on the filter, so it runs once on
            // open and does NOT re-drain per keystroke (the debounce no longer drains).
            // TSV is gated (select-mode only) so these few appends don't churn.
            if (section._connTraceCursor !== ""
                    && section._connTraceEntries.length < section._connTraceDrainCap)
                section._loadConnTraceEntries(false)
        })
    }

    // Set while an Add-rule dialog opened from this panel is on screen, so the
    // section can follow the user to Rules once the rule is in — a rule added
    // from Diagnostics is not applied yet, and leaving the user here reads as
    // nothing having happened.
    property bool _connRulePending: false
    // Create a rule from the row the user is looking at. Reuses the shell's own
    // dialog — no new rule semantics, no second way to author a rule.
    // "Which rule decides this row": the rule diagnostics probe for this
    // connection, asked by name — the rule host, else the name the trace saw —
    // since a domain rule cannot match a bare address. The address always
    // travels along so the probe answers for this connection.
    function _explainConnRow(ruleHost, name, ip, process) {
        var subject = ruleHost !== "" ? ruleHost : (name !== "" ? name : ip)
        if (subject === "")
            return
        root.notificationsController.explainInDiagnostics(
            subject, ip, process === "?" ? "" : process)
    }
    function _ruleFromConnRow(ruleType, value) {
        if (!root.ruleDialog || String(value || "") === "")
            return
        section._connRulePending = true
        root.ruleDialog.resetForNew(ruleType, value)
        root.ruleDialog.open()
    }
    Connections {
        target: root.ruleDialog
        function onAccepted() {
            if (!section._connRulePending)
                return
            section._connRulePending = false
            root.section = "rules"
        }
        function onRejected() {
            section._connRulePending = false
        }
    }

    // Identity of a trace row across snapshots. A single flow can appear twice
    // with different verdicts (permitted, then dropped), so the verdict is part
    // of the key — otherwise the drop, which is the interesting half, is
    // swallowed as a duplicate.
    function _connRowKey(e) {
        return "k" + String((e && e.process_path) || "")
            + "|" + String((e && e.local) || "")
            + "|" + String((e && e.remote) || "")
            + "|" + String((e && e.observed_at_ms) || 0)
            + "|" + String((e && e.verdict) || "")
    }
    // Poll the NEWEST page and prepend what we have not seen. Deliberately not
    // a re-drain of the whole ring: the open-time drain already pulled it, and
    // pushing 1000 rows through the pipe every couple of seconds would spend
    // real money on a diagnostic view. Existing row objects are kept by
    // reference so an active selection survives the merge.
    function _refreshConnTraceHead() {
        if (!section._connTraceShown || section._connTraceLoading || section._connIsHistory)
            return
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcConnTraceEntriesList !== "function")
            return
        var corr = nrrNativeBridge.rpcConnTraceEntriesList("", 200)
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            // Silent on failure: this is a background poll, and the manual
            // Refresh button is what reports an error the user asked for.
            if (!ok || section._connIsHistory)
                return
            var page = (payload && payload.page) || {}
            var items = page.items || []
            section._connObserverActive =
                (payload && payload["observer-active"]) !== false
            section._connGuiStreamEnabled =
                (payload && payload["gui-stream-enabled"]) !== false
            section._connLastRefreshMs = Date.now()
            var seen = {}
            var current = section._connTraceEntries
            for (var i = 0; i < current.length; i++)
                seen[section._connRowKey(current[i])] = true
            var fresh = []
            for (var j = 0; j < items.length; j++) {
                if (seen[section._connRowKey(items[j])] !== true)
                    fresh.push(items[j])
            }
            if (fresh.length === 0)
                return
            var merged = fresh.concat(current)
            if (merged.length > section._connTraceRingCap)
                merged = merged.slice(0, section._connTraceRingCap)
            section._connTraceEntries = merged
        })
    }
    // Age of the snapshot on screen, or the reason the poll is standing still.
    function _connRefreshStatusLabel() {
        if (section._connClockRev < 0 || section._connLastRefreshMs <= 0)
            return ""
        // Nothing is being served, so an age would only describe an empty page;
        // the empty state below already explains itself.
        if (!section._connGuiStreamEnabled)
            return ""
        if (section._connAutoRefresh
                && (section._connSel.length > 0 || connTraceList.contentY > 1))
            return root.tr("diag.conn-trace.auto-paused",
                "Paused — scroll to the top or clear the selection to resume")
        var secs = Math.max(0,
            Math.round((Date.now() - section._connLastRefreshMs) / 1000))
        return root.tr("diag.conn-trace.updated-ago", "updated %1 s ago").arg(secs)
    }

    // Snapshot poll. Stops when the list is hidden, the section is off-screen,
    // the window is minimized, the user has rows selected, or the list is
    // scrolled away from the top: new rows arrive at the HEAD, so refreshing
    // under a reader who has scrolled down moves the text they are reading.
    Timer {
        id: connAutoRefreshTimer
        interval: 2000
        repeat: true
        running: section._connTraceShown && section._connAutoRefresh
            && section._connGuiStreamEnabled
            && !section._connIsHistory
            && section._connSel.length === 0
            && connTraceList.contentY <= 1
            && section.visible
            && root.visibility !== Window.Minimized
        onTriggered: section._refreshConnTraceHead()
    }
    // Drives the age label only.
    Timer {
        id: connAgeTicker
        interval: 1000
        repeat: true
        running: section._connTraceShown && section.visible
        onTriggered: section._connClockRev++
    }

    ColumnLayout {
        width: section.availableWidth
        spacing: root.uiTheme.spacingMd
        // Read-only connection trace viewer.
        Frame {
            Layout.fillWidth: true
            padding: root.uiTheme.spacingMd - root.uiTheme.spacingXxs
            background: CardSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusSm }
            ColumnLayout {
                anchors.fill: parent
                spacing: root.uiTheme.spacingSm - root.uiTheme.spacingXxs

                Label {
                    text: root.tr("diag.conn-trace.title", "Connection trace")
                    color: root.textColor
                    font.bold: true
                }
                Label {
                    Layout.fillWidth: true
                    visible: section._connIsHistory
                    text: root.tr("diag.conn-history.subtitle",
                        "Connections your programs made over the chosen period, kept by the service on this computer: one line per program and destination, with how many times it connected. Only you can see your history, and it is never part of the diagnostic archive. Switch it off or clear it in Settings → Logs and diagnostics.")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                }
                Label {
                    Layout.fillWidth: true
                    visible: !section._connIsHistory
                    text: root.tr("diag.conn-trace.subtitle",
                        "Recently-observed outbound connections and which connection they actually left through (main or additional). Observation only — it never changes routing. The list refreshes on its own while it is open and is kept in memory only. (Writing connections to the on-disk log stays an opt-in in Settings.) Shows TCP/UDP connections — a ping (ICMP) leaves no connection to observe, so a pinged address will not appear here.")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                }

                // Now / History, and the period the history covers.
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    ThemedComboBox {
                        id: connModeCombo
                        theme: root.uiTheme
                        Layout.preferredWidth: 180
                        model: [ "now", "history" ]
                        function modeLabel(id) {
                            return id === "history"
                                ? root.tr("diag.conn-history.mode-history", "History")
                                : root.tr("diag.conn-history.mode-now", "Now")
                        }
                        labelResolver: function(item) { return connModeCombo.modeLabel(item) }
                        displayText: root.uiRevision >= 0 && currentIndex >= 0
                            ? modeLabel(model[currentIndex]) : ""
                        currentIndex: section._connIsHistory ? 1 : 0
                        popup.width: root.comboPopupWidth(connModeCombo, model, "",
                            function(item) { return connModeCombo.modeLabel(item) })
                        Accessible.name: root.tr("diag.conn-history.mode-a11y",
                            "Which connections to show") + ": " + displayText
                        ToolTip.visible: hovered
                        ToolTip.delay: 400
                        ToolTip.text: root.tr("diag.conn-history.mode-tip",
                            "Now: the latest connections, as they happen. History: what your programs connected to over a period, kept by the service.")
                        onActivated: section._setConnMode(model[currentIndex],
                            section._connHistoryPeriod)
                    }
                    ThemedComboBox {
                        id: connPeriodCombo
                        theme: root.uiTheme
                        visible: section._connIsHistory
                        Layout.preferredWidth: 200
                        model: [ "hour", "today", "week" ]
                        function periodLabel(id) {
                            if (id === "today")
                                return root.tr("diag.conn-history.period-today", "Today")
                            if (id === "week")
                                return root.tr("diag.conn-history.period-week", "Last 7 days")
                            return root.tr("diag.conn-history.period-hour", "Last hour")
                        }
                        labelResolver: function(item) { return connPeriodCombo.periodLabel(item) }
                        displayText: root.uiRevision >= 0 && currentIndex >= 0
                            ? periodLabel(model[currentIndex]) : ""
                        currentIndex: Pure.optionIndexByValue(model,
                            section._connHistoryPeriod, 0)
                        popup.width: root.comboPopupWidth(connPeriodCombo, model, "",
                            function(item) { return connPeriodCombo.periodLabel(item) })
                        Accessible.name: root.tr("diag.conn-history.period-a11y",
                            "Period of the history") + ": " + displayText
                        onActivated: section._setConnMode("history", model[currentIndex])
                    }
                    Item { Layout.fillWidth: true }
                }

                // Open / search / refresh / hide controls.
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    ThemedButton {
                        property string searchTargetId: "action.trace-entries"
                        theme: root.uiTheme
                        visible: !section._connTraceShown
                        enabled: !section._connTraceLoading
                        text: root.tr("diag.conn-trace.entries-button", "Show recent connections")
                        onClicked: section._loadConnTraceEntries(true)
                    }
                    ThemedTextField {
                        id: connTraceSearchField
                        accessibleLabel: root.uiRevision >= 0 ? root.tr("action.search", "Search") : ""
                        theme: root.uiTheme
                        Layout.fillWidth: true
                        visible: section._connTraceShown
                            && (section._connTraceEntries.length > 0
                                || section._connTraceFilter !== "")
                        placeholderText: root.tr("diag.conn-trace.entries-search-placeholder",
                            "Search all fields…")
                        // Debounce (see cache search).
                        onTextChanged: connTraceSearchDebounce.restart()
                    }
                    // Option and status first, the two buttons last: a check box
                    // wedged between two buttons reads as a third button.
                    CheckBox {
                        id: connAutoRefreshCheck
                        visible: section._connTraceShown && !section._connIsHistory
                        checked: section._connAutoRefresh
                        text: root.tr("diag.conn-trace.auto-refresh", "Refresh automatically")
                        contentItem: Label {
                            text: connAutoRefreshCheck.text
                            leftPadding: connAutoRefreshCheck.indicator.width
                                + connAutoRefreshCheck.spacing
                            color: root.textColor
                            verticalAlignment: Text.AlignVCenter
                        }
                        Accessible.name: connAutoRefreshCheck.text
                        onToggled: {
                            section._connAutoRefresh = checked
                            if (checked)
                                section._refreshConnTraceHead()
                        }
                    }
                    Label {
                        visible: section._connTraceShown && !section._connIsHistory
                            && section._connRefreshStatusLabel() !== ""
                        text: section._connRefreshStatusLabel()
                        color: root.mutedTextColor
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    }
                    ThemedButton {
                        property string searchTargetId: "action.trace-refresh-entries"
                        theme: root.uiTheme
                        visible: section._connTraceShown
                        enabled: !section._connTraceLoading
                        text: root.tr("diag.conn-trace.entries-refresh", "Refresh")
                        onClicked: section._loadConnTraceEntries(true)
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        visible: section._connTraceShown
                        text: root.tr("diag.conn-trace.entries-hide", "Hide connection trace")
                        onClicked: {
                            // Hide FIRST (see cache-entries hide, E).
                            section._connTraceShown = false
                            connTraceSearchField.text = ""
                        }
                    }
                }

                // View filters for the table below. All three are session-scoped
                // UI state (see `_connShowBlocked`) — they are not persisted, so a
                // relaunch always starts from the defaults documented there.
                // Plain CheckBox with an overridden `contentItem` Label, matching
                // every other checkbox in this section: the Fusion indicator is
                // themed already, only the label colour needs the theme applied.
                RowLayout {
                    Layout.fillWidth: true
                    visible: section._connTraceShown
                        && section._connTraceEntries.length > 0
                    spacing: root.uiTheme.spacingMd
                    CheckBox {
                        id: connShowBlockedCheck
                        checked: section._connShowBlocked
                        text: root.tr("diag.conn-trace.show-blocked", "Show blocked")
                        contentItem: Label {
                            text: connShowBlockedCheck.text
                            leftPadding: connShowBlockedCheck.indicator.width
                                + connShowBlockedCheck.spacing
                            color: root.textColor
                            verticalAlignment: Text.AlignVCenter
                        }
                        Accessible.name: connShowBlockedCheck.text
                        onToggled: {
                            section._connShowBlocked = checked
                            section._clearConnSelection()
                        }
                    }
                    CheckBox {
                        id: connShowLocalCheck
                        checked: section._connShowLocal
                        text: root.tr("diag.conn-trace.show-local",
                            "Show local connections")
                        contentItem: Label {
                            text: connShowLocalCheck.text
                            leftPadding: connShowLocalCheck.indicator.width
                                + connShowLocalCheck.spacing
                            color: root.textColor
                            verticalAlignment: Text.AlignVCenter
                        }
                        Accessible.name: connShowLocalCheck.text
                        ToolTip.visible: connShowLocalCheck.hovered
                        ToolTip.text: root.tr("diag.conn-trace.show-local-tip",
                            "Connections to your own machine or your local network (loopback, link-local, private LAN addresses). They never leave your network, so they say nothing about routing.")
                        onToggled: {
                            section._connShowLocal = checked
                            section._clearConnSelection()
                        }
                    }
                    CheckBox {
                        id: connOnlyIpv6Check
                        checked: section._connOnlyIpv6
                        text: root.tr("diag.conn-trace.only-ipv6", "IPv6 only")
                        contentItem: Label {
                            text: connOnlyIpv6Check.text
                            leftPadding: connOnlyIpv6Check.indicator.width
                                + connOnlyIpv6Check.spacing
                            color: root.textColor
                            verticalAlignment: Text.AlignVCenter
                        }
                        Accessible.name: connOnlyIpv6Check.text
                        ToolTip.visible: connOnlyIpv6Check.hovered
                        ToolTip.text: root.tr("diag.conn-trace.only-ipv6-tip",
                            "Show only connections made over IPv6. They are observed, but routing rules do not apply to that family yet — so these are the connections currently travelling outside your policy. Link-local IPv6 counts as local, so tick \"Show local connections\" as well to see it.")
                        onToggled: {
                            section._connOnlyIpv6 = checked
                            section._clearConnSelection()
                        }
                    }
                    // How the rows are grouped; remembered in the preferences.
                    Label {
                        text: root.tr("diag.conn-trace.group-by", "Group")
                        color: root.textColor
                    }
                    ThemedComboBox {
                        id: connGroupByCombo
                        theme: root.uiTheme
                        Layout.preferredWidth: 180
                        model: Pure.CONN_TRACE_GROUPINGS
                        labelResolver: function(item) { return section._connGroupByLabel(item) }
                        displayText: root.uiRevision >= 0 && currentIndex >= 0
                            ? section._connGroupByLabel(model[currentIndex]) : ""
                        currentIndex: Pure.optionIndexByValue(model, section._connGroupBy, 1)
                        popup.width: root.comboPopupWidth(connGroupByCombo, model, "",
                            function(item) { return section._connGroupByLabel(item) })
                        Accessible.name: root.tr("diag.conn-trace.group-by-a11y",
                            "How to group the connections") + ": " + displayText
                        ToolTip.visible: hovered
                        ToolTip.delay: 400
                        ToolTip.text: root.tr("diag.conn-trace.group-by-tip",
                            "By folder: programs of one folder and of the folders inside it form one group, and the group offers a rule for the whole folder.")
                        onActivated: section._setConnGroupBy(model[currentIndex])
                    }
                    Item { Layout.fillWidth: true }
                }

                // 250ms debounce for the connection-trace search field.
                Timer {
                    id: connTraceSearchDebounce
                    interval: 250
                    repeat: false
                    onTriggered: {
                        // Filter the loaded ring only; no drain. The
                        // ≤1000-entry ring is pulled in one large page on open (see
                        // _loadConnTraceEntries), so the client filter already sees the
                        // whole ring without the per-keystroke page-drain that froze
                        // the view (each append rebuilt the render model).
                        section._connTraceFilter = connTraceSearchField.text
                    }
                }

                // Error state.
                Label {
                    Layout.fillWidth: true
                    visible: section._connTraceError !== ""
                    text: section._connTraceError
                    color: root.uiTheme.colorAccent
                    wrapMode: Text.WordWrap
                }
                // First-load spinner surrogate.
                Label {
                    Layout.fillWidth: true
                    visible: section._connTraceLoading && section._connTraceEntries.length === 0
                    text: root.tr("diag.conn-trace.entries-loading", "Loading connections...")
                    color: root.mutedTextColor
                }
                // Empty state.
                Label {
                    Layout.fillWidth: true
                    visible: section._connTraceShown && !section._connTraceLoading
                        && section._connTraceError === ""
                        && section._connTraceEntries.length === 0
                    text: section._connIsHistory
                        ? (!section._connHistoryAvailable
                            ? root.tr("diag.conn-history.unavailable",
                                "The connection history cannot be kept right now. The service log says why.")
                            : !section._connHistoryEnabled
                                ? root.tr("diag.conn-history.off",
                                    "Your connection history is switched off in Settings → Logs and diagnostics.")
                                : root.tr("diag.conn-history.empty",
                                    "No connections in this period"))
                        : !section._connGuiStreamEnabled
                        ? root.tr("diag.conn-trace.gui-stream-off",
                            "Showing the connection trace is switched off in Settings → Logs and diagnostics. Observation itself keeps running.")
                        : section._connObserverActive
                            ? root.tr("diag.conn-trace.entries-empty",
                                "No connections observed yet")
                            : root.tr("diag.conn-trace.observer-unavailable",
                                "The service is not observing connections right now, so this list stays empty. The service log says why.")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                }
                ThemedButton {
                    theme: root.uiTheme
                    visible: !section._connIsHistory && !section._connGuiStreamEnabled
                    text: root.tr("action.open-logs-diagnostics-settings",
                        "Open Logs and diagnostics settings")
                    Accessible.role: Accessible.Button
                    Accessible.name: text
                    onClicked: root.openSettingsCategory("diagnostics")
                }
                // The history is honest about what it could not keep.
                Label {
                    Layout.fillWidth: true
                    visible: section._connIsHistory && section._connTraceShown
                        && section._connHistoryRemoved > 0
                    text: root.tr("diag.conn-history.removed",
                        "%1 older entries were removed to keep the history within its size limit, so it may cover less than the period you chose.")
                        .arg(section._connHistoryRemoved)
                    color: root.uiTheme.colorWarning
                    wrapMode: Text.WordWrap
                    font.pixelSize: Math.max(11, root.uiTheme.baseFontSizePx - 1)
                }
                Label {
                    Layout.fillWidth: true
                    visible: section._connIsHistory && section._connTraceShown
                        && section._connHistorySkipped > 0
                    text: root.tr("diag.conn-history.skipped",
                        "%1 connections came too fast to be recorded and are missing from the history.")
                        .arg(section._connHistorySkipped)
                    color: root.uiTheme.colorWarning
                    wrapMode: Text.WordWrap
                    font.pixelSize: Math.max(11, root.uiTheme.baseFontSizePx - 1)
                }
                // No-match state. Covers the search field AND the two view
                // filters — with "Show blocked" off, an all-blocked trace would
                // otherwise render as a silent empty table.
                Label {
                    Layout.fillWidth: true
                    visible: section._connTraceEntries.length > 0
                        && section._connFiltered.length === 0
                    text: root.tr("diag.conn-trace.entries-no-match",
                        "No connections match the current filters")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                }

                // Copy toolbar — see the cache table twin.
                RowLayout {
                    Layout.fillWidth: true
                    visible: section._connTraceShown && section._connTraceEntries.length > 0
                    spacing: root.uiTheme.spacingSm
                    ThemedButton {
                        theme: root.uiTheme
                        text: root.tr("diag.copy-all-shown", "Copy all shown")
                        onClicked: root.copyToClipboard(section._connRowsTsv())
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        visible: section._connSelectedCount() > 0
                        text: root.tr("diag.copy-selected", "Copy selected")
                            + " (" + section._connSelectedCount() + ")"
                        onClicked: section._copyConnSelected()
                    }
                }
                Label {
                    Layout.fillWidth: true
                    visible: section._connTraceShown && section._connTraceEntries.length > 0
                    text: root.tr("diag.table.select-hint",
                        "Click a row to select it (Ctrl+click to toggle, Shift+click to extend), then press Ctrl+C to copy. Right-click for more options.")
                    color: root.mutedTextColor
                    font.pixelSize: Math.max(11, root.uiTheme.baseFontSizePx - 1)
                    wrapMode: Text.WordWrap
                }

                // Column headers. Each carries a hover tooltip
                // explaining the column; the "Egress" one enumerates every status
                // and states the trace is observation-only (never changes routing).
                RowLayout {
                    Layout.fillWidth: true
                    visible: section._connTraceShown && section._connTraceEntries.length > 0
                    spacing: root.uiTheme.spacingSm
                    // Every header is clickable to sort (a `_connSortArrow` suffix
                    // marks the active column) and keeps its explanatory tooltip;
                    // each elides rather than overlapping its neighbour.
                    SortHeader {
                        id: connHdrProcess
                        theme: root.uiTheme
                        onActivated: section._toggleConnSort("process")
                        Layout.fillWidth: true
                        text: root.tr("diag.conn-trace.col-process", "Process")
                            + section._connSortArrow("process")
                        color: root.mutedTextColor
                        font.bold: true
                        elide: Text.ElideRight
                        HoverHandler { id: connHdrProcessHover; cursorShape: Qt.PointingHandCursor }
                        TapHandler {
                            acceptedButtons: Qt.LeftButton
                            onTapped: section._toggleConnSort("process")
                        }
                        ToolTip.visible: connHdrProcessHover.hovered
                        ToolTip.text: root.tr("diag.conn-trace.col-process-tip",
                            "The application that opened the connection. Hover a row's process name to see its full path.")
                    }
                    SortHeader {
                        id: connHdrRemote
                        theme: root.uiTheme
                        onActivated: section._toggleConnSort("remote")
                        Layout.preferredWidth: section._connRemoteColWidth
                        text: root.tr("diag.conn-trace.col-remote", "Remote")
                            + section._connSortArrow("remote")
                        color: root.mutedTextColor
                        font.bold: true
                        elide: Text.ElideRight
                        HoverHandler { id: connHdrRemoteHover; cursorShape: Qt.PointingHandCursor }
                        TapHandler {
                            acceptedButtons: Qt.LeftButton
                            onTapped: section._toggleConnSort("remote")
                        }
                        ToolTip.visible: connHdrRemoteHover.hovered
                        ToolTip.text: root.tr("diag.conn-trace.col-remote-tip",
                            "The destination address and port the connection went to. Below it, the name this address was answered for, when one was seen; \"(+N)\" means N more names share the address — hover the name for the full list.")
                    }
                    SortHeader {
                        id: connHdrEgress
                        theme: root.uiTheme
                        onActivated: section._toggleConnSort("egress")
                        Layout.preferredWidth: 110
                        text: root.tr("diag.conn-trace.col-egress", "Egress")
                            + section._connSortArrow("egress")
                        color: root.mutedTextColor
                        font.bold: true
                        elide: Text.ElideRight
                        HoverHandler { id: connHdrEgressHover; cursorShape: Qt.PointingHandCursor }
                        TapHandler {
                            acceptedButtons: Qt.LeftButton
                            onTapped: section._toggleConnSort("egress")
                        }
                        ToolTip.visible: connHdrEgressHover.hovered
                        ToolTip.text: root.tr("diag.conn-trace.col-egress-tip",
                            "Which connection the traffic actually left through: Main (your main connection), Additional (the additional connection, usually a VPN), Loopback (local, never leaves the PC), Other (another adapter), Unknown (couldn't be determined). This is observation only — it never changes routing.")
                    }
                    SortHeader {
                        id: connHdrVerdict
                        theme: root.uiTheme
                        onActivated: section._toggleConnSort("verdict")
                        Layout.preferredWidth: section._connVerdictColWidth
                        text: root.tr("diag.conn-trace.col-verdict", "Verdict")
                            + section._connSortArrow("verdict")
                        color: root.mutedTextColor
                        font.bold: true
                        elide: Text.ElideRight
                        HoverHandler { id: connHdrVerdictHover; cursorShape: Qt.PointingHandCursor }
                        TapHandler {
                            acceptedButtons: Qt.LeftButton
                            onTapped: section._toggleConnSort("verdict")
                        }
                        ToolTip.visible: connHdrVerdictHover.hovered
                        ToolTip.text: root.tr("diag.conn-trace.col-verdict-tip",
                            "Whether the connection was allowed or dropped. A \"Blocked\" row may be a drop by the system firewall or an antivirus — not necessarily NetRuleRouter.")
                    }
                }

                // Never shown: measures the widest verdict label in the cells' font.
                Label {
                    id: connVerdictProbe
                    visible: false
                    text: root.tr("diag.conn-trace.verdict.block-by-nrr", "Blocked (NetRuleRouter)")
                        + "\n" + root.tr("diag.conn-trace.verdict.block-by-other", "Blocked (another program)")
                }

                // A plain "Blocked" is an unattributed drop, so the note tells
                // it apart from NetRuleRouter's own blocks.
                Label {
                    Layout.fillWidth: true
                    visible: section._connTraceShown && section._connTraceEntries.length > 0
                    text: root.tr("diag.conn-trace.verdict-note",
                        "\"Blocked\" means some filter in the system dropped the connection, such as a firewall or an antivirus. \"Blocked (NetRuleRouter)\" means NetRuleRouter stopped it: a deny rule, or leak protection while the additional connection is not working. Apart from that, NetRuleRouter does not block traffic on your main connection.")
                    color: root.mutedTextColor
                    font.pixelSize: Math.max(11, root.uiTheme.baseFontSizePx - 1)
                    wrapMode: Text.WordWrap
                }

                // Virtualized list (see the cache table). Group-header and
                // data rows have different heights; ListView handles the variable
                // delegate heights and only builds the visible band, so the open
                // drain no longer eagerly instantiates every row. The viewport
                // height comes from `_connGroupedBuild.height`, which counts those
                // two row shapes as it flattens the model.
                ListView {
                    id: connTraceList
                    Layout.fillWidth: true
                    Layout.preferredHeight: Math.min(section._listMaxHeight,
                        Math.max(section._listLineHeight,
                            Number(section._connGroupedBuild.height || 0)))
                    visible: section._connTraceShown
                        && section._connGroupedModel.length > 0
                    clip: true
                    interactive: contentHeight > height
                    ScrollBar.vertical: ScrollBar {
                        policy: connTraceList.contentHeight > connTraceList.height
                            ? ScrollBar.AlwaysOn : ScrollBar.AsNeeded
                    }
                    // Ctrl+C copies the selected rows / Escape clears (see
                    // the cache twin). Focus arrives via the row MouseArea.
                    Keys.onPressed: function(event) {
                        if (event.matches(StandardKey.Copy)) {
                            section._copyConnSelected()
                            event.accepted = true
                        } else if (event.key === Qt.Key_Escape) {
                            section._clearConnSelection()
                            event.accepted = true
                        }
                    }
                    // Reuse the cached `_connFiltered` (render-capped
                    // to `_renderCap`); `_connGroupedModel` is `_connRendered` when
                    // grouping is off, else the header-interleaved grouped list.
                    model: section._connTraceShown
                        ? section._connGroupedModel
                        : []
                    delegate: Item {
                        id: connRowItem
                        width: connTraceList.width
                        // A synthetic group header row vs a real row.
                        readonly property bool _isHeader: !!(modelData && modelData._isGroupHeader)
                        // Leak: a secondary-rule address permitted out the primary
                        // link. Tinted red so it is visible at a glance.
                        readonly property bool _isLeakMismatch: !_isHeader
                            && !!modelData
                            && modelData.expected_route === "secondary"
                            && modelData.egress_role === "primary"
                            && modelData.verdict === "permit"
                        implicitHeight: _isHeader
                            ? connGroupHeader.implicitHeight : connRowCol.implicitHeight
                        Rectangle {
                            visible: connRowItem._isLeakMismatch
                            anchors.fill: parent
                            color: root.uiTheme.colorDanger
                            opacity: 0.08
                            z: -1
                        }
                        // Group key of a synthetic header row; "" for data rows.
                        readonly property string _groupKey: connRowItem._isHeader
                            ? String((modelData && modelData._groupKey) || "") : ""
                        // The folder rule a folder header offers; "" otherwise.
                        readonly property string _groupRule: connRowItem._isHeader
                            ? String((modelData && modelData._groupRule) || "") : ""
                        // Reads `root.diagConnGroupExpandRev` through the helper so a
                        // toggle re-evaluates this binding (mirrors the cache table).
                        readonly property bool _groupExpanded: connRowItem._isHeader
                            && section._isConnGroupExpanded(connRowItem._groupKey)
                        // Group header (shown only for synthetic header items).
                        // Collapsed by default; the title is the click target, and
                        // the leading chevron states which way it goes. The header
                        // and the data-row handlers below are gated on `_isHeader`,
                        // so the two never compete for the same delegate.
                        RowLayout {
                            id: connGroupHeader
                            visible: connRowItem._isHeader
                            width: parent.width
                            spacing: root.uiTheme.spacingSm
                            Label {
                                id: connGroupHeaderLabel
                                Layout.fillWidth: true
                                topPadding: root.uiTheme.spacingXs
                                text: connRowItem._isHeader
                                    ? (connRowItem._groupExpanded ? "▾ " : "▸ ")
                                        + section._connGroupHeaderText(modelData)
                                    : ""
                                color: root.uiTheme.colorAccent
                                font.bold: true
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                Accessible.role: Accessible.Button
                                Accessible.name: connGroupHeaderLabel.text
                                MouseArea {
                                    anchors.fill: parent
                                    enabled: connRowItem._isHeader
                                    acceptedButtons: Qt.LeftButton
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: section._toggleConnGroupExpand(connRowItem._groupKey)
                                }
                            }
                            ThemedButton {
                                theme: root.uiTheme
                                // Where programs or their folders cannot be
                                // routed there is no rule to offer.
                                visible: connRowItem._groupRule !== ""
                                    && root.supports("appRouting")
                                    && root.supports("appPathRules")
                                text: root.tr("diag.conn-trace.rule-for-folder",
                                    "Rule for this folder…")
                                ToolTip.visible: hovered
                                ToolTip.delay: 400
                                ToolTip.text: Pure.displayText(connRowItem._groupRule)
                                onClicked: section._ruleForConnFolder(connRowItem._groupRule)
                            }
                        }
                        // Selection state (never for synthetic headers).
                        readonly property bool _selected:
                            !connRowItem._isHeader && section._connRowSelected(modelData)
                        // Whole-row right-click → copy. TSV so paste keeps columns.
                        readonly property string _rowTsv: section._connRowTsv(modelData)
                        // Accent-tinted selection highlight, behind content
                        // (coexists with the leak-mismatch red tint above).
                        Rectangle {
                            visible: connRowItem._selected
                            anchors.fill: parent
                            color: root.uiTheme.colorAccent
                            opacity: 0.14
                            z: -1
                        }
                        // Left-click row selection (plain / Ctrl / Shift),
                        // disabled on group headers. Under the row content so hover
                        // tooltips still work; grabs focus for the list-level Ctrl+C.
                        MouseArea {
                            anchors.fill: parent
                            enabled: !connRowItem._isHeader
                            acceptedButtons: Qt.LeftButton
                            onPressed: function(mouse) {
                                section._selectConnRow(
                                    index, modelData,
                                    (mouse.modifiers & Qt.ControlModifier) !== 0,
                                    (mouse.modifiers & Qt.ShiftModifier) !== 0)
                                connTraceList.forceActiveFocus()
                                mouse.accepted = true
                            }
                        }
                        TapHandler {
                            enabled: !connRowItem._isHeader
                            acceptedButtons: Qt.RightButton
                            onTapped: {
                                if (!connRowItem._selected)
                                    section._selectConnRow(index, modelData, false, false)
                                connTraceList.forceActiveFocus()
                                connRowMenu.popup()
                            }
                        }
                        // Per-column values of this row, for the single-value
                        // copy items below (same columns as `_connRowTsv`).
                        readonly property string _vProcess:
                            String((modelData && modelData.process) || "")
                        readonly property string _vProcessPath:
                            String((modelData && modelData.process_path) || "")
                        readonly property string _vRemote:
                            String((modelData && modelData.remote) || "")
                        // The address without its port, either family: the
                        // service always appends ":port".
                        readonly property string _vRemoteAddr: {
                            var raw = connRowItem._vRemote
                            // A kept row carries the address alone.
                            if (modelData && modelData._history)
                                return raw
                            var at = raw.lastIndexOf(":")
                            return at > 0 ? raw.substring(0, at) : raw
                        }
                        readonly property string _vRemoteIp:
                            /^\d{1,3}(\.\d{1,3}){3}$/.test(connRowItem._vRemoteAddr)
                                ? connRowItem._vRemoteAddr : ""
                        readonly property string _vRuleHost:
                            String((modelData && modelData.rule_host) || "")
                        readonly property var _vRemoteHosts:
                            section._connRemoteHosts(modelData)
                        readonly property string _vRemoteHostFirst:
                            connRowItem._vRemoteHosts.length > 0
                                ? String(connRowItem._vRemoteHosts[0]) : ""
                        readonly property string _vRemoteTip:
                            section._connRemoteTip(modelData)
                        readonly property string _vBlockReason: {
                            var reason = String((modelData && modelData.block_reason) || "")
                            return reason === "" ? ""
                                : root.tr("notifications.block-notice.reason." + reason, "")
                        }
                        readonly property string _vEgress:
                            section._connEgressLabel(modelData && modelData.egress_role)
                        readonly property string _vVerdict:
                            section._connVerdictLabel(modelData && modelData.verdict)
                        readonly property string _vProto:
                            section._connProtoLabel(modelData && modelData.proto)
                        readonly property string _vLocal:
                            String((modelData && modelData.local) || "")
                        readonly property string _vObserved:
                            Pure.formatTimestamp(modelData && modelData.observed_at_ms)
                        Menu {
                            id: connRowMenu
                            MenuItem {
                                visible: connRowItem._vRemoteIp !== ""
                                text: root.tr("diag.conn-trace.rule-for-address",
                                    "Rule for this address…")
                                onTriggered: section._ruleFromConnRow(
                                    "exact-ip", connRowItem._vRemoteIp)
                            }
                            MenuItem {
                                // Application rules match on the executable
                                // NAME (the file picker reduces a path the same
                                // way), so the row's basename is the value.
                                visible: connRowItem._vProcess !== ""
                                    && connRowItem._vProcess !== "?"
                                text: root.tr("diag.conn-trace.rule-for-app",
                                    "Rule for this application…")
                                onTriggered: section._ruleFromConnRow(
                                    "application", connRowItem._vProcess)
                            }
                            MenuItem {
                                visible: connRowItem._vRuleHost !== ""
                                    || connRowItem._vRemoteHostFirst !== ""
                                    || connRowItem._vRemoteAddr !== ""
                                text: root.tr("diag.conn-trace.why-this-route", "Why this connection?")
                                onTriggered: section._explainConnRow(
                                    connRowItem._vRuleHost, connRowItem._vRemoteHostFirst,
                                    connRowItem._vRemoteAddr, connRowItem._vProcess)
                            }
                            // "Is it us or the site?" for the name this
                            // connection was for.
                            MenuItem {
                                visible: connRowItem._vRemoteHostFirst !== ""
                                    || connRowItem._vRuleHost !== ""
                                text: root.tr("diag.conn-trace.check-site", "Check site…")
                                onTriggered: root.notificationsController.checkSiteInDiagnostics(
                                    connRowItem._vRemoteHostFirst !== ""
                                        ? connRowItem._vRemoteHostFirst : connRowItem._vRuleHost)
                            }
                            MenuSeparator { }
                            MenuItem {
                                text: root.tr("action.copy-row", "Copy row")
                                onTriggered: root.copyToClipboard(connRowItem._rowTsv)
                            }
                            MenuItem {
                                text: root.tr("diag.copy-selected", "Copy selected")
                                visible: section._connSelectedCount() > 0
                                onTriggered: section._copyConnSelected()
                            }
                            MenuItem {
                                text: root.tr("diag.copy-all-shown", "Copy all shown")
                                onTriggered: root.copyToClipboard(section._connRowsTsv())
                            }
                            MenuSeparator { }
                            // Single-column copies — the executable path and the
                            // remote address are what actually gets pasted into
                            // a rule, a search box or a support message.
                            MenuItem {
                                visible: connRowItem._vProcess !== ""
                                text: root.copyValueLabel(connRowItem._vProcess)
                                onTriggered: root.copyToClipboard(connRowItem._vProcess)
                            }
                            MenuItem {
                                visible: connRowItem._vProcessPath !== ""
                                text: root.copyValueLabel(connRowItem._vProcessPath)
                                onTriggered: root.copyToClipboard(connRowItem._vProcessPath)
                            }
                            // The cell may show a shortened name; these copy it whole.
                            MenuItem {
                                visible: connRowItem._vRemoteAddr !== ""
                                text: root.tr("action.copy-address", "Copy address")
                                onTriggered: root.copyToClipboard(connRowItem._vRemoteAddr)
                            }
                            MenuItem {
                                visible: connRowItem._vRemoteHostFirst !== ""
                                text: root.tr("action.copy-name", "Copy name")
                                onTriggered: root.copyToClipboard(connRowItem._vRemoteHostFirst)
                            }
                            MenuItem {
                                visible: connRowItem._vRemoteHosts.length > 1
                                text: root.tr("action.copy-all-names", "Copy all names")
                                onTriggered: root.copyToClipboard(
                                    connRowItem._vRemoteHosts.join("\n"))
                            }
                            MenuItem {
                                visible: connRowItem._vEgress !== ""
                                text: root.copyValueLabel(connRowItem._vEgress)
                                onTriggered: root.copyToClipboard(connRowItem._vEgress)
                            }
                            MenuItem {
                                visible: connRowItem._vVerdict !== ""
                                text: root.copyValueLabel(connRowItem._vVerdict)
                                onTriggered: root.copyToClipboard(connRowItem._vVerdict)
                            }
                            MenuItem {
                                visible: connRowItem._vProto !== ""
                                text: root.copyValueLabel(connRowItem._vProto)
                                onTriggered: root.copyToClipboard(connRowItem._vProto)
                            }
                            MenuItem {
                                visible: connRowItem._vLocal !== ""
                                text: root.copyValueLabel(connRowItem._vLocal)
                                onTriggered: root.copyToClipboard(connRowItem._vLocal)
                            }
                            MenuItem {
                                visible: connRowItem._vObserved !== ""
                                text: root.copyValueLabel(connRowItem._vObserved)
                                onTriggered: root.copyToClipboard(connRowItem._vObserved)
                            }
                        }
                        ColumnLayout {
                            id: connRowCol
                            visible: !connRowItem._isHeader
                            width: parent.width
                            spacing: 0
                            RowLayout {
                            Layout.fillWidth: true
                            spacing: root.uiTheme.spacingSm
                            Label {
                                id: connProcLabel
                                Layout.fillWidth: true
                                text: Pure.displayText((modelData && modelData.process) || "—")
                                color: root.textColor
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                // Full exe path on hover.
                                readonly property string procPath:
                                    Pure.displayText((modelData && modelData.process_path) || "")
                                HoverHandler { id: connProcHover }
                                ToolTip.visible: connProcHover.hovered
                                    && connProcLabel.procPath !== ""
                                ToolTip.text: connProcLabel.procPath
                            }
                            // Elided in the middle, past the label floor, so the
                            // address and the "(+N)" both stay in view.
                            Label {
                                id: connRemoteCell
                                Layout.preferredWidth: section._connRemoteColWidth
                                Layout.maximumWidth: section._connRemoteColWidth
                                text: connRemoteMetrics.height >= 0
                                    ? section._connRemoteCellText(modelData, connRemoteMetrics,
                                        connRemoteCell.width - connRemoteCell.leftPadding
                                            - connRemoteCell.rightPadding)
                                    : ""
                                color: root.textColor
                                // Names come from DNS answers and may hold `<`.
                                textFormat: Text.PlainText
                                elide: Text.ElideMiddle
                                FontMetrics { id: connRemoteMetrics; font: connRemoteCell.font }
                                Accessible.name: connRowItem._vRemoteTip !== ""
                                    ? connRowItem._vRemote + "\n" + connRowItem._vRemoteTip
                                    : connRowItem._vRemote
                                HoverHandler { id: connRemoteHover }
                                ToolTip.visible: connRemoteHover.hovered
                                    && connRowItem._vRemoteTip !== ""
                                // Shown as plain: the shared tooltip reads AutoText as rich only
                                // from a tag on its first line, which is always our own
                                // heading; the names follow on lines of their own.
                                ToolTip.text: connRowItem._vRemoteTip
                            }
                            Label {
                                id: connEgressCell
                                Layout.preferredWidth: 110
                                // A leak-mismatch row marks its egress
                                // cell red with a ⚠ and explains itself on hover.
                                text: (connRowItem._isLeakMismatch ? "⚠ " : "")
                                    + section._connEgressLabel(modelData && modelData.egress_role)
                                color: connRowItem._isLeakMismatch
                                    ? root.uiTheme.colorDanger
                                    : ((modelData && modelData.egress_role === "secondary")
                                        ? root.uiTheme.colorSuccess
                                        : ((modelData && modelData.egress_role === "unknown")
                                            ? root.uiTheme.colorWarning : root.mutedTextColor))
                                elide: Text.ElideRight
                                HoverHandler { id: connEgressHover }
                                ToolTip.visible: connEgressHover.hovered
                                    && connRowItem._isLeakMismatch
                                ToolTip.text: root.tr("diag.conn-trace.leak-mismatch-tip",
                                    "Mismatch: this address belongs to a rule routed to the additional adapter, but the connection was allowed out over the MAIN connection — a leak indicator.")
                            }
                            Label {
                                Layout.preferredWidth: section._connVerdictColWidth
                                // A "block" is only shown
                                // as NetRuleRouter's when the drop's WFP filter is
                                // actually ours; a foreign drop (firewall/AV) is
                                // labelled and coloured as such, never as our doing.
                                text: {
                                    if (modelData && modelData.verdict === "block") {
                                        var by = String(modelData.blocked_by || "")
                                        if (by === "netrulerouter")
                                            return root.tr("diag.conn-trace.verdict.block-by-nrr", "Blocked (NetRuleRouter)")
                                        if (by === "other")
                                            return root.tr("diag.conn-trace.verdict.block-by-other", "Blocked (another program)")
                                        if (by === "unknown")
                                            return root.tr("diag.conn-trace.verdict.block-by-unknown", "Blocked (owner could not be verified)")
                                    }
                                    return section._connVerdictLabel(modelData && modelData.verdict)
                                }
                                color: {
                                    if (!(modelData && modelData.verdict === "block"))
                                        return root.mutedTextColor
                                    // Our block = danger red; a foreign block =
                                    // warning amber (informational, not our fault).
                                    return (String(modelData.blocked_by || "") === "netrulerouter")
                                        ? root.uiTheme.colorDanger
                                        : root.uiTheme.colorWarning
                                }
                                elide: Text.ElideRight
                                // Which of our filters did it, in the words the
                                // block notice uses.
                                HoverHandler { id: connVerdictHover }
                                ToolTip.visible: connVerdictHover.hovered
                                    && connRowItem._vBlockReason !== ""
                                ToolTip.text: connRowItem._vBlockReason
                            }
                        }
                        Label {
                            Layout.fillWidth: true
                            // The relay note is what keeps a fake-IP flow from
                            // reading as the service going out on its own account.
                            text: (modelData && modelData._history)
                                ? root.tr("diag.conn-history.row-detail",
                                    "%1 times  ·  %2 – %3")
                                    .arg(Number(modelData._attempts || 0))
                                    .arg(Pure.formatTimestamp(modelData._first_seen_ms))
                                    .arg(Pure.formatTimestamp(modelData.observed_at_ms))
                                : section._connProtoLabel(modelData && modelData.proto)
                                + "  ·  " + root.tr("diag.conn-trace.entries-from", "from") + " "
                                + String((modelData && modelData.local) || "—")
                                + "  ·  "
                                + Pure.formatTimestamp(modelData && modelData.observed_at_ms)
                                + (String((modelData && modelData.relay_for) || "") !== ""
                                    ? "  ·  " + root.tr("diag.conn-trace.relay-for", "relay for %1")
                                        .arg(String(modelData.relay_for))
                                    : "")
                            color: root.mutedTextColor
                            font.pixelSize: Math.max(11, root.uiTheme.baseFontSizePx - 1)
                            wrapMode: Text.WordWrap
                        }
                        Label {
                            Layout.fillWidth: true
                            readonly property double heldAtMs:
                                Number((modelData && modelData._held_at_ms) || 0)
                            visible: heldAtMs > 0
                            text: heldAtMs > 0
                                ? root.tr("diag.conn-trace.learned-route",
                                    "First connection held at %1 while the address was being learned, then sent over the additional connection")
                                    .arg(Pure.formatTimestamp(heldAtMs))
                                : ""
                            color: root.mutedTextColor
                            font.pixelSize: Math.max(11, root.uiTheme.baseFontSizePx - 1)
                            wrapMode: Text.WordWrap
                        }
                        }
                    }
                }

                // Truncation notice (see cache table). The comparison is against
                // what the render cap actually kept off screen: rows behind a
                // collapsed group are one click away and are NOT truncation, so a
                // fully collapsed trace that fits never raises the notice.
                Label {
                    Layout.fillWidth: true
                    visible: section._connTraceShown && section._connDroppedByCap > 0
                    text: root.tr("diag.cache.render-truncated",
                        "Showing the first %1 of %2 matches — refine your search to narrow it.")
                        .arg(section._connFiltered.length - section._connDroppedByCap)
                        .arg(section._connFiltered.length)
                    color: root.uiTheme.colorWarning
                    font.pixelSize: Math.max(11, root.uiTheme.baseFontSizePx - 1)
                    wrapMode: Text.WordWrap
                }

                // Load-more affordance — present only while a further page exists.
                ThemedButton {
                    theme: root.uiTheme
                    visible: section._connTraceCursor !== ""
                    enabled: !section._connTraceLoading
                    text: root.tr("action.load-more", "Load more")
                    onClicked: section._loadConnTraceEntries(false)
                }
            }
        }
    }
}
