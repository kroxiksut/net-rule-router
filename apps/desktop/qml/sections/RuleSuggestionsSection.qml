// Suggested addresses: hosts the sites you route turned out to need, plus the
// ones you previously told the service to stop offering. One table, grouped
// by registrable domain (a subdomain-by-subdomain list was unreadable once a
// single site pulled in a dozen hosts of the same domain) — every action here
// acts on the group's candidate IDs. Each candidate retains its own match
// scope; grouping by domain must never widen a proposed rule.
//
// There is deliberately no "keep on the main route" button: doing nothing
// already leaves a pending domain there, and the intro says so. A dismissed
// domain only stops being offered — "Allow again" lifts that and nothing
// else.
import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../components"
import "../lib/pure.js" as Pure

ColumnLayout {
    id: section
    property var root
    readonly property bool managedRulesLocked: root.managedPolicyRulesLocked === true
    spacing: root.uiTheme.spacingMd

    /// `main-route` | `newest` | `consumers` | `name`. Defaults to the main-route
    /// order: what does not open without the additional route is what the user
    /// is here to fix, so it belongs at the top.
    property string sortMode: "main-route"
    /// Hostname whose dependents are being shown alone; empty shows all.
    property string consumerFilter: ""
    /// Free-text search across domain, observed hosts, and consumer names.
    property string searchQuery: ""
    /// Domains ticked for the footer's bulk actions.
    property var checkedDomains: []
    /// How many domain groups render before "Show N more" -- reset whenever
    /// the visible set's shape changes so a fresh search/filter/sort starts
    /// collapsed again. Keeps one heavily-linked site's long list short
    /// without touching the domain-group model itself.
    property int visibleGroupLimit: 8
    onSearchQueryChanged: section.visibleGroupLimit = 8
    onConsumerFilterChanged: section.visibleGroupLimit = 8
    onSortModeChanged: section.visibleGroupLimit = 8
    /// contentY to restore once a mutation reshapes the list -- negative
    /// means nothing pending. Rebuilding the group model otherwise snaps
    /// the scroll position back to zero on every delete/accept/dismiss.
    property real _pendingScrollY: -1

    /// Sites the user marked as answering the main route with a refusal. Kept
    /// as the service last reported it — the mark is service state, and the
    /// panel must not invent a local truth about it.
    property var refusingAnchors: []

    function _isRefusingAnchor(host) {
        var h = String(host || "").toLowerCase()
        for (var i = 0; i < section.refusingAnchors.length; i += 1) {
            if (String(section.refusingAnchors[i]).toLowerCase() === h) return true
        }
        return false
    }

    /// Tell the service this site answers the main route with a refusal (or take
    /// it back). The annotation does not overrule another host's own successful
    /// main-link evidence or certify what the browser received.
    function _toggleRefusingAnchor(host) {
        if (managedRulesLocked) return
        var hostname = String(host || "")
        if (hostname === "") return
        if (!root.bridgeAvailable || typeof root.rpc.rpcRefusingAnchorSet !== "function") {
            root.statusLine = root.tr("status.bindings-require-service",
                "Adapter bindings can only be changed while the background service is running.")
            return
        }
        var want = !section._isRefusingAnchor(hostname)
        var corr = root.rpc.rpcRefusingAnchorSet({ "hostname": hostname, "refusing": want })
        if (!corr || corr === "") return
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (!ok) {
                root.statusLine = root.ipcErrorLabel(code)
                return
            }
            section.refusingAnchors = (payload || {}).refusing || []
            root.statusLine = want
                ? root.tr("status.refusing-anchor-on",
                        "{name} is marked as refusing addresses on the main connection.")
                    .replace("{name}", hostname)
                : root.tr("status.refusing-anchor-off",
                        "The mark on {name} was removed.").replace("{name}", hostname)
            section._refresh()
        })
    }

    /// True while a probe pass is running. It is a request, not a stream: the
    /// service accepts the pass and the verdicts arrive with the next refresh,
    /// so this only guards against a second press mid-flight.
    property bool probeBusy: false

    function _probeMainRoute() {
        if (section.probeBusy) return
        if (!root.bridgeAvailable || typeof root.rpc.rpcAutoRuleCandidatesProbe !== "function") {
            root.statusLine = root.tr("status.bindings-require-service",
                "Adapter bindings can only be changed while the background service is running.")
            return
        }
        var corr = root.rpc.rpcAutoRuleCandidatesProbe({ "ids": [] })
        if (!corr || corr === "") return
        section.probeBusy = true
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            section.probeBusy = false
            if (!ok) {
                root.statusLine = root.ipcErrorLabel(code)
                return
            }
            var accepted = Number((payload || {}).accepted || 0)
            root.statusLine = accepted > 0
                ? root.tr("status.main-route-check-started",
                        "Checking {count} addresses over the main connection...")
                    .replace("{count}", String(accepted))
                : root.tr("status.main-route-check-nothing",
                    "Everything here was checked recently.")
            // The verdicts land in the service's own ledger; the list re-reads
            // them on the next refresh rather than being patched here.
            _refreshLater.restart()
        })
    }

    Timer {
        id: _refreshLater
        interval: 4000
        onTriggered: section._refresh()
    }

    /// A few of the names the service dropped — three is enough to recognise
    /// one's own site, and the rest would only make the line longer.
    function _inertSampleText() {
        var names = root.autoRuleSuggestionsController.autoRuleInertSample || []
        return names.slice(0, 3).join(", ")
    }

    function _refresh() {
        if (typeof root.autoRuleSuggestionsController.refreshAutoRuleCandidates === "function") root.autoRuleSuggestionsController.refreshAutoRuleCandidates()
        if (typeof root.autoRuleSuggestionsController.refreshAutoRuleDismissed === "function") root.autoRuleSuggestionsController.refreshAutoRuleDismissed()
    }
    // Loaded lazily (see Main.qml's StackLayout) — fetch once on first show,
    // and again whenever the user comes back to this page: the service's
    // pending set can change while the user was elsewhere in the app.
    Component.onCompleted: section._refresh()
    onVisibleChanged: if (visible) section._refresh()

    /// The list is fetched, never pushed on its own, so a page already on
    /// screen when the service starts would sit empty until the user navigated
    /// away and back. Reading `_routingBackendConnected()` inside a binding is
    /// what makes this track the live service rather than the window's default
    /// "connected" optimism.
    readonly property bool _serviceOnline: root._routingBackendConnected()
    /// Reads still owed to the catch-up below.
    property int _catchUpLeft: 0
    on_ServiceOnlineChanged: {
        if (!section._serviceOnline) return
        // The service answers health well before its first candidate pass
        // finishes, so the read at connect time can land on a store that is
        // still empty. A few spaced retries cover that window without turning
        // the page into a poller.
        section._catchUpLeft = 6
        section._refresh()
        _catchUpTimer.restart()
    }

    Timer {
        id: _catchUpTimer
        interval: 5000
        repeat: true
        onTriggered: {
            if (!section._serviceOnline || section._catchUpLeft <= 0
                    || (root.autoRuleSuggestionsController.autoRuleCandidates || []).length > 0) {
                stop()
                return
            }
            section._catchUpLeft -= 1
            section._refresh()
        }
    }

    // Grouped ONCE per data change (candidates/dismissed arrays), filtered +
    // sorted ONCE per UI change (sort/filter). Delegates below only ever read
    // the already-computed group objects — never re-derive anything.
    readonly property var mergedGroups: Pure.groupAutoRuleRows(
        root.autoRuleSuggestionsController.autoRuleCandidates, root.autoRuleSuggestionsController.autoRuleDismissed)
    /// Answered addresses are history, not work — off by default, and the
    /// toggle says how many are hiding behind it.
    property bool showDismissed: false
    readonly property int dismissedCount:
        Pure.countDismissedAutoRuleHosts(section.mergedGroups)
    readonly property var statusFilteredGroups: Pure.filterAutoRuleGroupsByStatus(
        section.mergedGroups, section.showDismissed)
    /// Hosts the main route already serves are not wrong, they are just not
    /// work — the site pulling them reaches them without a tunnel. Behind a
    /// toggle rather than dropped, so "why isn't this host here" has a visible
    /// answer.
    property bool showServedByMainLink: false
    readonly property int servedByMainLinkCount:
        Pure.countAutoRuleHostsServedByMainLink(section.statusFilteredGroups)
    readonly property var mainLinkFilteredGroups: Pure.filterAutoRuleGroupsServedByMainLink(
        section.statusFilteredGroups, section.showServedByMainLink)
    readonly property var consumerFilteredGroups: Pure.filterAutoRuleGroups(
        section.mainLinkFilteredGroups, section.consumerFilter)
    readonly property var displayGroups: Pure.sortAutoRuleGroups(
        Pure.searchAutoRuleGroups(section.consumerFilteredGroups, section.searchQuery),
        section.sortMode)
    // Truncated slice actually handed to the Repeater -- see
    // `visibleGroupLimit` above. Selection/search/sort keep reading the full
    // `displayGroups` so off-screen matches stay selectable.
    readonly property var visibleDisplayGroups: section.displayGroups.slice(0, section.visibleGroupLimit)
    readonly property int hiddenGroupCount: Math.max(0, section.displayGroups.length - section.visibleGroupLimit)

    onMergedGroupsChanged: section._restoreScrollPositionIfPending()

    // Membership as a map, rebuilt once per selection change: "select all" puts
    // every visible domain in the list, and a linear scan per row would make
    // each toggle cost rows x selected.
    readonly property var checkedSet: {
        var set = ({})
        for (var i = 0; i < section.checkedDomains.length; i += 1) {
            set[section.checkedDomains[i]] = true
        }
        return set
    }
    function _isChecked(domain) { return section.checkedSet[domain] === true }
    function _setChecked(domain, on) {
        var next = []
        for (var i = 0; i < section.checkedDomains.length; i += 1) {
            if (section.checkedDomains[i] !== domain) next.push(section.checkedDomains[i])
        }
        if (on) next.push(domain)
        section.checkedDomains = next
    }
    // Tri-state for the toolbar "select all" checkbox: 0 none of the
    // currently visible groups are checked, 1 all of them are, 2 some are.
    // Reads only `displayGroups`/`checkedDomains` -- one O(visible) pass per
    // change, never a per-row rescan, so it stays flat as the list grows.
    readonly property int visibleCheckedState: {
        var groups = section.displayGroups
        if (groups.length === 0) return 0
        var anyChecked = false
        var anyUnchecked = false
        for (var i = 0; i < groups.length; i += 1) {
            if (section._isChecked(groups[i].domain)) anyChecked = true
            else anyUnchecked = true
            if (anyChecked && anyUnchecked) return 2
        }
        return anyChecked ? 1 : 0
    }
    // Checks every visible group, or clears just the visible ones if any are
    // already checked -- selections outside the current search/filter are
    // left alone, mirroring the rules table's header checkbox.
    function _toggleSelectAllVisible() {
        var groups = section.displayGroups
        if (groups.length === 0) return
        var next
        if (section.visibleCheckedState === 0) {
            next = section.checkedDomains.slice()
            for (var i = 0; i < groups.length; i += 1) {
                if (next.indexOf(groups[i].domain) < 0) next.push(groups[i].domain)
            }
        } else {
            var visible = {}
            for (var j = 0; j < groups.length; j += 1) visible[groups[j].domain] = true
            next = []
            for (var k = 0; k < section.checkedDomains.length; k += 1) {
                if (!visible[section.checkedDomains[k]]) next.push(section.checkedDomains[k])
            }
        }
        section.checkedDomains = next
    }
    // Backed by `root.suggestionsExpandedDomains` so an open host list
    // survives switching tabs, not just this section's own lifetime.
    function _isExpanded(domain) { return !!root.suggestionsExpandedDomains[domain] }
    function _toggleExpanded(domain) {
        var copy = Object.assign({}, root.suggestionsExpandedDomains)
        copy[domain] = !copy[domain]
        root.suggestionsExpandedDomains = copy
    }

    // How many "needed by" sites a group shows before the rest fold away. A
    // popular address is wanted by a dozen sites; listing them all turned the
    // card into a page. Section-local: unlike the host list, this is a reading
    // convenience, not a place the user leaves work half-done.
    readonly property int consumersShownCollapsed: 3
    /// Observed names spelled out before the rest are counted; enough to
    /// recognize the client behind them, short enough to stay one line.
    readonly property int membersShownInReach: 4
    property var expandedConsumerDomains: ({})
    function _consumersExpanded(domain) { return !!section.expandedConsumerDomains[domain] }
    function _toggleConsumers(domain) {
        // Reassign: mutating the object in place does not re-evaluate bindings.
        var copy = Object.assign({}, section.expandedConsumerDomains)
        copy[domain] = !copy[domain]
        section.expandedConsumerDomains = copy
    }
    function _shownConsumers(group) {
        var all = group.consumers || []
        return section._consumersExpanded(group.domain)
            ? all : all.slice(0, section.consumersShownCollapsed)
    }

    function _groupByDomain(domain) {
        for (var i = 0; i < section.displayGroups.length; i += 1) {
            if (section.displayGroups[i].domain === domain) return section.displayGroups[i]
        }
        return null
    }
    // Ids across every checked domain, split by status — what the footer's
    // "Add" / "Never suggest" / "Allow again" buttons act on.
    function _checkedPendingIds() {
        var out = []
        for (var i = 0; i < section.checkedDomains.length; i += 1) {
            var g = section._groupByDomain(section.checkedDomains[i])
            if (g) out = out.concat(g.pendingIds)
        }
        return out
    }
    function _checkedDismissedIds() {
        var out = []
        for (var i = 0; i < section.checkedDomains.length; i += 1) {
            var g = section._groupByDomain(section.checkedDomains[i])
            if (g) out = out.concat(g.dismissedIds)
        }
        return out
    }

    /// Every id the service currently holds, pending or dismissed, across
    /// every domain -- not just what the search/filter/pagination happen to
    /// show. What "Clear all" forgets.
    function _allIds() {
        var out = []
        for (var i = 0; i < section.mergedGroups.length; i += 1) {
            var g = section.mergedGroups[i]
            out = out.concat(g.pendingIds).concat(g.dismissedIds)
        }
        return out
    }
    /// Snapshots the list's scroll offset right before a mutation goes out --
    /// the reply arrives async and rebuilds the group model, so the restore
    /// itself happens later, off `onMergedGroupsChanged`.
    function _rememberScrollPosition() {
        var flick = suggestionsScroll.contentItem
        if (flick) section._pendingScrollY = flick.contentY
    }
    function _restoreScrollPositionIfPending() {
        if (section._pendingScrollY < 0) return
        var target = section._pendingScrollY
        section._pendingScrollY = -1
        Qt.callLater(function() {
            var flick = suggestionsScroll.contentItem
            if (!flick) return
            var maxY = Math.max(0, flick.contentHeight - flick.height)
            flick.contentY = Math.min(target, maxY)
        })
    }

    function _acceptIds(ids, asAnyZone) {
        if (!ids || ids.length === 0) return
        section._rememberScrollPosition()
        root.autoRuleSuggestionsController.acceptAutoRuleCandidates(ids, asAnyZone === true)
    }
    function _dismissIds(ids) {
        if (!ids || ids.length === 0) return
        section._rememberScrollPosition()
        root.autoRuleSuggestionsController.dismissAutoRuleCandidates(ids)
    }
    function _restoreIds(ids) {
        if (!ids || ids.length === 0) return
        section._rememberScrollPosition()
        root.autoRuleSuggestionsController.restoreAutoRuleDismissed(ids)
    }
    /// Erases the answer rather than recording one, so the address comes back
    /// on its own evidence — every id of the group, answered or not.
    function _forgetIds(ids) {
        if (!ids || ids.length === 0) return
        section._rememberScrollPosition()
        root.autoRuleSuggestionsController.forgetAutoRuleCandidates(ids)
    }
    function _checkedAllIds() {
        return section._checkedPendingIds().concat(section._checkedDismissedIds())
    }
    function _clearCheckedSelection() { section.checkedDomains = [] }

    /// "How do you know?" — the user is being asked to change their own
    /// routing, so the evidence travels with the offer.
    function _evidence(host) {
        var parts = []
        var signal = String(host.signal || "")
        if (signal !== "") parts.push(root.tr("tray.auto-rules.signal." + signal, signal))
        // As sure as the probe of the additional route made it; the grouped
        // row does not carry the probe, the service's own row does.
        if (signal !== "" && host.status === "pending") {
            var rows = root.autoRuleSuggestionsController.autoRuleCandidates || []
            var raw = null
            for (var r = 0; r < rows.length; r += 1) {
                if (String((rows[r] || {}).id || "") === String(host.id || "")) { raw = rows[r]; break }
            }
            var reach = Pure.siteOfferReach(signal, raw ? raw["secondary-reach"] : null)
            if (reach !== "") parts.push(root.tr("tray.auto-rules.reach." + reach, reach))
        }
        var seen = Number(host.observations || 0)
        if (seen > 0) {
            parts.push(root.tr("tray.auto-rules.detail-observations", "seen in {count} visits")
                .replace("{count}", String(seen)))
        }
        var affinity = Number(host.affinity || 0)
        if (affinity > 0) {
            parts.push(root.tr("tray.auto-rules.detail-affinity",
                    "belongs to this site {percent}% of the time")
                .replace("{percent}", String(Math.round(affinity * 100))))
        }
        return parts.join(" · ")
    }
    /// The mark an offer carries when it rests on less than the service would
    /// add on its own, with the basis it does rest on. Such an offer is only
    /// ever asked: it is never added automatically.
    function _lessCertainText(host) {
        var slug = String((host || {}).lessCertain || "")
        if (slug === "") return ""
        var mark = root.tr("rules.suggestions.inbox.less-certain", "less certain")
        var basis = root.tr("rules.suggestions.less-certain." + slug, "")
            .replace("{site}", Pure.displayText(host.anchor || ""))
        return basis !== "" ? mark + ": " + basis : mark
    }
    /// The same mark on the domain row, which stays visible while the hosts
    /// are collapsed: the first pending host that carries one speaks for it.
    function _groupLessCertainText(group) {
        var hosts = (group && group.hosts) || []
        for (var i = 0; i < hosts.length; i += 1) {
            if (hosts[i].status === "pending" && String(hosts[i].lessCertain || "") !== "")
                return section._lessCertainText(hosts[i])
        }
        return ""
    }
    /// How far the rule reaches versus how far the evidence goes.
    ///
    /// Every offer is written as `*.x`, so accepting one routes names nobody
    /// has seen. Listing what WAS seen is the difference between confirming an
    /// offer and confirming a guess — a background client's six hosts under a
    /// third-party apex is exactly how a whole domain lands on the tunnel.
    function _reachText(host) {
        var scope = host.isApp === true
            ? root.tr("rules.suggestions.inbox.reach-app",
                "The rule sends every connection of {app} through the additional connection.")
                .replace("{app}", Pure.displayText(host.domain || host.match || ""))
            : root.tr("rules.suggestions.inbox.reach",
                "The rule covers every name under {domain}.")
                .replace("{domain}", Pure.displayText(host.match))
        var members = host.observedMembers || []
        if (members.length === 0) return scope
        var shownCount = Math.min(members.length, section.membersShownInReach)
        var shown = Pure.displayTextList(members.slice(0, shownCount)).join(", ")
        if (members.length > shownCount) {
            shown += " " + root.tr("rules.suggestions.inbox.reach-more", "+{count} more")
                .replace("{count}", String(members.length - shownCount))
        }
        return scope + " " + root.tr("rules.suggestions.inbox.reach-seen", "Seen so far: {hosts}.")
            .replace("{hosts}", shown)
    }
    /// What the main route does with this address — a FACT, never advice.
    ///
    /// "The main route reaches it" is not "you don't need this": a site can
    /// answer a main-link address with a refusal (ChatGPT does), which is the
    /// very case the address is being offered for. Only the negative verdict is
    /// a recommendation, and it says so.
    function _behaviorText(host) {
        var slug = String(host.primaryBehavior || "")
        if (slug === "responds") {
            // Reachable AND the site is known to refuse main-link addresses: the
            // bare "reaches it" would read as "you don't need this", which is
            // exactly wrong here.
            if (host.anchorRefusesMainLink === true) {
                return root.tr("rules.suggestions.inbox.behavior-responds-refusing",
                    "the main connection reaches this host; the linked site is marked as refusing addresses")
            }
            return root.tr("rules.suggestions.inbox.behavior-responds", "the main connection reaches it")
        }
        if (slug === "stalls")
            return root.tr("rules.suggestions.inbox.behavior-stalls", "connections to it stall on the main connection")
        return root.tr("rules.suggestions.inbox.behavior-unknown", "not checked on the main connection")
    }
    /// Whose name the offer is: the site's own, or a third party it pulls in.
    ///
    /// A fact, like the behaviour line above it — not a recommendation. A
    /// third-party name is often exactly what a site needs to work; it is just
    /// worth knowing that approving it routes somebody else's service too.
    ///
    /// An offer a host signed about ITSELF has no site to be third-party to,
    /// and the line is left out rather than guessed — saying nothing beats
    /// calling an ad host one of the site's own names.
    function _ownershipText(host) {
        if (host.thirdParty === undefined || host.thirdParty === null) return ""
        return host.thirdParty === true
            ? root.tr("rules.suggestions.inbox.ownership-third-party",
                "a third-party service the site pulls in")
            : root.tr("rules.suggestions.inbox.ownership-own-name",
                "one of the site's own names")
    }
    function _isPrimaryConsumer(consumer) {
        return String((consumer || {}).route || "") === "primary"
    }
    /// Copies exactly the clicked site's name, not the whole "Needed by" cell —
    /// same clipboard bridge and confirmation the Diagnostics tables use.
    function _copyConsumerName(name) {
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.copyToClipboard !== "function") return
        nrrNativeBridge.copyToClipboard(String(name))
        root.statusLine = root.tr("status.copied-to-clipboard", "Copied to clipboard.")
    }
    function _sortLabel(mode) {
        if (mode === "main-route")
            return root.tr("rules.suggestions.inbox.sort-main-route",
                "What the main connection can't reach first")
        if (mode === "consumers") return root.tr("rules.suggestions.inbox.sort-consumers", "By number of sites")
        if (mode === "name") return root.tr("rules.suggestions.inbox.sort-name", "By name")
        return root.tr("rules.suggestions.inbox.sort-newest", "Newest first")
    }

    Label {
        Layout.fillWidth: true
        // A wrapping Text still reports its UNWRAPPED width as implicitWidth,
        // and a StackLayout sizes to the widest child's preferred width — so
        // without this the intro sentence alone decided how wide the whole
        // page wanted to be, and the columns beside it got squeezed.
        Layout.preferredWidth: 0
        wrapMode: Text.Wrap
        textFormat: Text.StyledText
        color: root.textColor
        // Tracks whether there is any data at all, not whether the current
        // search/filter matches something -- a zero-match search keeps this
        // intro on screen and puts its own message inside the list frame
        // below instead, so the rest of the layout does not collapse while
        // the user is still typing.
        text: section.statusFilteredGroups.length > 0
            ? root.tr("rules.suggestions.table.intro",
                "Every address below was pulled in by a site you route. Adding one <b>sends it through the additional connection together with the site that needs it</b> — <i>anything you leave alone keeps going through the main connection</i>. A dismissed address <i>only stops being offered</i>; \"Allow again\" lifts that suppression and nothing else.")
            : (root.autoRuleSuggestionsController.autoRuleLoadFailed
                ? root.tr("rules.suggestions.inbox.load-failed",
                    "Could not read the suggestions from the service. Try again in a moment.")
                : section.dismissedCount > 0 && !section.showDismissed
                ? root.tr("rules.suggestions.inbox.empty-but-answered",
                    "Nothing is waiting for an answer. {n} address(es) you answered earlier are hidden — turn on \"Show answered\" to revisit one.")
                    .replace("{n}", String(section.dismissedCount))
                : root.tr("rules.suggestions.inbox.empty", "Nothing is waiting for an answer right now."))
        Accessible.role: Accessible.StaticText
        // Screen readers get plain text — strip the styling tags used for visual emphasis.
        Accessible.name: text.replace(/<\/?[a-z]+>/gi, "")
    }

    ManagedPolicyRequestsPanel { root: section.root }

    Label {
        Layout.fillWidth: true
        Layout.preferredWidth: 0
        visible: section.managedRulesLocked
        wrapMode: Text.WordWrap
        color: root.mutedTextColor
        text: root.managedPolicyRecoveryRequired ? root.managedPolicyRecoveryText
            : root.tr("managed-policy.member-help", "Only the appointed owner can change the managed rules. You can ask the owner to review an address.")
    }

    DiscoveryEpisodesPanel {
        root: section.root
        episodes: root.autoRuleSuggestionsController.discoveryEpisodes
        omitted: root.autoRuleSuggestionsController.discoveryOmitted
        limitations: root.autoRuleSuggestionsController.discoveryLimitations
    }

    /// Why the list is empty, when the service knows: companions it saw but
    /// did not offer because they already travel the route a rule would send
    /// them to. Its own Label, so an empty screen with nothing to explain
    /// looks exactly as it did before.
    Label {
        Layout.fillWidth: true
        // A wrapping Text reports its UNWRAPPED width as implicitWidth, and
        // this line carries hostnames — without a preferred width it would
        // drive the whole page wider than the window.
        Layout.preferredWidth: 0
        visible: section.mergedGroups.length === 0
            && root.uiRevision >= 0 && root.autoRuleSuggestionsController.autoRuleInertDropped > 0
        wrapMode: Text.Wrap
        color: root.mutedTextColor
        text: root.tr("rules.suggestions.inbox.empty-all-inert",
                "The service saw {count} addresses beside your sites, but each already goes over the connection it would be sent to — a rule would change nothing. For example: {sample}.")
            .replace("{count}", String(root.autoRuleSuggestionsController.autoRuleInertDropped))
            .replace("{sample}", section._inertSampleText())
        Accessible.role: Accessible.StaticText
        Accessible.name: text
    }

    /// Shown after an accept the service could not finish on its own: the page
    /// the suggestion came from keeps its old connections until reloaded.
    Label {
        Layout.fillWidth: true
        Layout.preferredWidth: 0
        visible: root.uiRevision >= 0 && root.autoRuleSuggestionsController.autoRuleReloadHint
        wrapMode: Text.Wrap
        color: root.mutedTextColor
        text: root.tr("rules.suggestions.accept.reload-page",
                "The rule is applied. Reload the page you were on (F5) so it takes effect.")
        Accessible.role: Accessible.StaticText
        Accessible.name: text
    }

    // Toolbar. A single RowLayout demanded the SUM of every control's width as
    // the page's minimum, so the filter chip and its long checkbox pushed the
    // whole section past the window edge. A Flow wraps to the next line
    // instead; recipe 32 is why it sits inside an Item. Controls that belong
    // together share a Row, the rest wrap on their own.
    Item {
        Layout.fillWidth: true
        Layout.preferredHeight: toolbarFlow.height
        // Data may exist even when the current search/filter shows nothing --
        // the row (and its search box, and the "show answered" toggle) must
        // stay reachable so it can be cleared.
        visible: section.mergedGroups.length > 0

        Flow {
            id: toolbarFlow
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            Row {
                spacing: root.uiTheme.spacingSm
                Label {
                    anchors.verticalCenter: parent.verticalCenter
                    text: root.tr("rules.suggestions.inbox.sort", "Sort")
                    color: root.mutedTextColor
                }
                ThemedComboBox {
                    id: sortCombo
                    theme: root.uiTheme
                    // Wide enough for the longest option in the current
                    // language, so neither the closed box nor the list cuts it.
                    width: {
                        var widest = 0
                        if (root.uiRevision >= 0) {
                            for (var i = 0; i < model.length; i += 1)
                                widest = Math.max(widest,
                                    sortLabelMetrics.advanceWidth(section._sortLabel(model[i])))
                        }
                        return Math.min(440, Math.max(220, Math.ceil(widest)
                            + root.uiTheme.spacingSm * 3 + sortLabelMetrics.height * 2))
                    }
                    FontMetrics { id: sortLabelMetrics; font: sortCombo.font }
                    model: ["main-route", "newest", "consumers", "name"]
                    labelResolver: function(item) { return section._sortLabel(String(item)) }
                    displayText: root.uiRevision >= 0 ? section._sortLabel(section.sortMode) : ""
                    currentIndex: model.indexOf(section.sortMode)
                    onActivated: section.sortMode = String(model[currentIndex])
                    Accessible.role: Accessible.ComboBox
                    Accessible.name: root.tr("rules.suggestions.inbox.sort", "Sort")
                }
            }

            Row {
                spacing: root.uiTheme.spacingSm
                Label {
                    anchors.verticalCenter: parent.verticalCenter
                    text: root.tr("action.search", "Search")
                    color: root.mutedTextColor
                }
                ThemedTextField {
                    id: suggestionsSearchField
                    theme: root.uiTheme
                    width: 220
                    placeholderText: root.uiRevision >= 0
                        ? root.tr("rules.suggestions.inbox.search-placeholder",
                            "Search by domain, host, or site")
                        : ""
                    text: section.searchQuery
                    onTextChanged: section.searchQuery = text
                    Accessible.role: Accessible.EditableText
                    Accessible.name: root.tr("action.search", "Search")
                }
                ThemedButton {
                    theme: root.uiTheme
                    visible: section.searchQuery !== ""
                    text: root.tr("action.clear", "Clear")
                    Accessible.role: Accessible.Button
                    Accessible.name: text
                    onClicked: { section.searchQuery = ""; suggestionsSearchField.text = "" }
                }
            }

            Row {
                spacing: root.uiTheme.spacingSm
                CheckBox {
                    id: selectAllVisibleCheckBox
                    anchors.verticalCenter: parent.verticalCenter
                    tristate: true
                    checkState: section.visibleCheckedState === 1
                        ? Qt.Checked
                        : (section.visibleCheckedState === 2 ? Qt.PartiallyChecked : Qt.Unchecked)
                    onClicked: section._toggleSelectAllVisible()
                    Accessible.role: Accessible.CheckBox
                    Accessible.name: root.tr("action.select-all", "Select all")
                    ToolTip.visible: hovered
                    ToolTip.delay: 400
                    ToolTip.text: root.tr("rules.suggestions.inbox.select-all-tooltip",
                        "Select or clear every address currently shown.")
                }
                Label {
                    anchors.verticalCenter: parent.verticalCenter
                    text: root.tr("action.select-all", "Select all")
                    color: root.textColor
                }
            }

            CheckBox {
                id: showDismissedToggle
                visible: section.dismissedCount > 0 || section.showDismissed
                checked: section.showDismissed
                text: root.tr("rules.suggestions.inbox.show-dismissed",
                    "Show answered ({n})").replace("{n}", String(section.dismissedCount))
                onClicked: section.showDismissed = checked
                ToolTip.visible: hovered
                ToolTip.text: root.tr("rules.suggestions.inbox.show-dismissed-tooltip",
                    "Also list the addresses you told the app not to suggest again, so you can change your mind about one.")
                Accessible.role: Accessible.CheckBox
                Accessible.name: text
                Accessible.description: ToolTip.text
            }

            CheckBox {
                id: showServedToggle
                visible: section.servedByMainLinkCount > 0 || section.showServedByMainLink
                checked: section.showServedByMainLink
                text: root.tr("rules.suggestions.inbox.show-served-by-main-link",
                    "Show ones the main connection already handles ({n})")
                    .replace("{n}", String(section.servedByMainLinkCount))
                onClicked: section.showServedByMainLink = checked
                ToolTip.visible: hovered
                ToolTip.text: root.tr("rules.suggestions.inbox.show-served-by-main-link-tooltip",
                    "These hosts have positive evidence on the main connection and are hidden from pending work. That does not certify the browser page. Check the specific site if it still fails.")
                Accessible.role: Accessible.CheckBox
                Accessible.name: text
                Accessible.description: ToolTip.text
            }

            Label {
                visible: section.consumerFilter !== ""
                height: sortCombo.height
                verticalAlignment: Text.AlignVCenter
                // elide needs a width, and the site name is arbitrary length.
                width: Math.min(implicitWidth, 320)
                elide: Text.ElideRight
                color: root.textColor
                text: root.tr("rules.suggestions.inbox.filter-active", "Showing only what {name} needs")
                    .replace("{name}", Pure.displayText(section.consumerFilter))
            }
            CheckBox {
                visible: section.consumerFilter !== ""
                enabled: !section.managedRulesLocked
                checked: section._isRefusingAnchor(section.consumerFilter)
                text: root.tr("rules.suggestions.inbox.mark-refusing",
                    "This site refuses addresses on the main connection")
                onClicked: section._toggleRefusingAnchor(section.consumerFilter)
                ToolTip.visible: hovered
                ToolTip.text: root.tr("rules.suggestions.inbox.mark-refusing-tooltip",
                    "Record an access refusal by the selected site. This mark does not override successful main-connection evidence for another host. Check the specific site to distinguish an HTTP refusal from a connection failure.")
                Accessible.role: Accessible.CheckBox
                Accessible.name: text
                Accessible.description: ToolTip.text
            }
            ThemedButton {
                theme: root.uiTheme
                visible: section.consumerFilter !== ""
                text: root.tr("rules.suggestions.inbox.filter-clear", "Show everything")
                Accessible.role: Accessible.Button
                Accessible.name: text
                onClicked: section.consumerFilter = ""
            }
            ThemedButton {
                theme: root.uiTheme
                text: section.probeBusy
                    ? root.tr("rules.suggestions.inbox.action-check-main-route-busy", "Checking...")
                    : root.tr("rules.main-route.action-check", "Check the main connection")
                enabled: !section.probeBusy && section.mergedGroups.length > 0
                ToolTip.visible: hovered
                ToolTip.text: root.tr("rules.suggestions.inbox.action-check-main-route-tooltip",
                    "Tries to reach these addresses over the main connection and marks what it finds. Answering there does not mean the site works there — it only means the address is reachable.")
                Accessible.role: Accessible.Button
                Accessible.name: text
                Accessible.description: ToolTip.text
                onClicked: section._probeMainRoute()
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.suggestions.inbox.action-forget-all", "Clear all")
                enabled: !section.managedRulesLocked
                ToolTip.visible: hovered
                ToolTip.text: root.tr("rules.suggestions.inbox.action-forget-all-tooltip",
                    "Removes every suggestion together with your answers, so these addresses can be offered again later.")
                Accessible.role: Accessible.Button
                Accessible.name: text
                Accessible.description: ToolTip.text
                onClicked: clearAllSuggestionsConfirm.open()
            }
        }
    }

    ScrollView {
        id: suggestionsScroll
        Layout.fillWidth: true
        Layout.fillHeight: true
        // Stays up whenever there is any data at all, so its frame does not
        // move while a search/filter narrows the match count to zero -- the
        // "nothing found" state renders INSIDE it instead, below.
        visible: section.mergedGroups.length > 0
        clip: true
        contentWidth: availableWidth

        ColumnLayout {
            width: suggestionsScroll.availableWidth
            spacing: root.uiTheme.spacingSm

            // Says why the frame is empty, and only when the reason is the
            // user's own search or filter or the "main route handles it"
            // toggle; otherwise the intro above already explains.
            //
            // The served case states CONNECTIVITY and stops there: the user is
            // often looking at a browser error, and a refused certificate is
            // checked inside the browser, never on the network, so we must not
            // name it.
            Label {
                id: emptyFrameNote
                readonly property bool hiddenAsServed: section.mainLinkFilteredGroups.length === 0
                    && section.servedByMainLinkCount > 0
                readonly property bool narrowedByUser: section.searchQuery.trim() !== ""
                    || section.consumerFilter !== ""
                Layout.fillWidth: true
                // Recipe 39: the served sentence is long enough to widen the page.
                Layout.preferredWidth: 0
                Layout.topMargin: root.uiTheme.spacingMd
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                visible: section.displayGroups.length === 0
                    && (emptyFrameNote.hiddenAsServed || emptyFrameNote.narrowedByUser)
                color: root.mutedTextColor
                text: root.uiRevision >= 0 && emptyFrameNote.hiddenAsServed
                    ? root.tr("rules.suggestions.inbox.empty-served-by-main-link",
                        "These {n} hosts have answered on the main connection and are hidden from pending work. A connection response does not certify the browser page. Check the specific site if it still fails; the report distinguishes HTTP refusals from connection failures.")
                        .replace("{n}", String(section.servedByMainLinkCount))
                    : root.tr("rules.suggestions.inbox.search-empty", "No addresses match your search.")
                Accessible.role: Accessible.StaticText
                Accessible.name: text
            }

            Repeater {
                model: section.visibleDisplayGroups
                // `modelData` on purpose: these are plain merged objects, and
                // a delegate declaring `required property` stops receiving
                // the context object.
                delegate: Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: groupBody.implicitHeight + 2 * root.uiTheme.spacingSm
                    color: "transparent"
                    border.width: root.uiTheme.borderWidth
                    border.color: root.uiTheme.stateDefaultBorder
                    radius: root.uiTheme.radiusSm

                    ColumnLayout {
                        id: groupBody
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        anchors.margins: root.uiTheme.spacingSm
                        spacing: root.uiTheme.spacingXs

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: root.uiTheme.spacingSm

                            CheckBox {
                                Layout.alignment: Qt.AlignTop
                                checked: section._isChecked(modelData.domain)
                                onToggled: section._setChecked(modelData.domain, checked)
                                Accessible.role: Accessible.CheckBox
                                Accessible.name: modelData.domain
                            }

                            ThemedButton {
                                Layout.alignment: Qt.AlignTop
                                theme: root.uiTheme
                                flat: true
                                text: section._isExpanded(modelData.domain)
                                    ? root.tr("action.hide-details", "Hide details")
                                    : root.tr("action.show-details", "Show details")
                                Accessible.role: Accessible.Button
                                Accessible.name: text
                                onClicked: section._toggleExpanded(modelData.domain)
                            }

                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 2

                                Label {
                                    Layout.fillWidth: true
                                    wrapMode: Text.Wrap
                                    font.bold: true
                                    color: root.textColor
                                    textFormat: Text.PlainText
                                    text: modelData.isApp === true
                                        ? root.tr("rules.suggestions.inbox.app-group", "Application {name}")
                                            .replace("{name}", Pure.displayText(modelData.domain))
                                        : Pure.displayText(modelData.domain)
                                }
                                Label {
                                    Layout.fillWidth: true
                                    font.pixelSize: 12
                                    color: root.mutedTextColor
                                    text: root.tr("rules.suggestions.table.group-hosts", "Hosts observed: {count}")
                                        .replace("{count}", String(modelData.hosts.length))
                                        + (Pure.countShownPendingAutoRuleHosts(modelData) > 0
                                            ? " · " + root.tr("rules.suggestions.table.status-pending", "Pending")
                                                + " (" + Pure.countShownPendingAutoRuleHosts(modelData) + ")"
                                            : "")
                                        + (modelData.dismissedIds.length > 0
                                            ? " · " + root.tr("rules.suggestions.table.status-dismissed", "Dismissed")
                                                + " (" + modelData.dismissedIds.length + ")"
                                            : "")
                                }
                                Label {
                                    Layout.fillWidth: true
                                    wrapMode: Text.Wrap
                                    font.pixelSize: 12
                                    color: root.textColor
                                    textFormat: Text.PlainText
                                    text: section._groupLessCertainText(modelData)
                                    visible: text !== ""
                                    Accessible.role: Accessible.StaticText
                                    Accessible.name: text
                                }

                                // Who needs it. Each site is a button: pressing
                                Label {
                                    Layout.fillWidth: true
                                    wrapMode: Text.Wrap
                                    textFormat: Text.PlainText
                                    color: root.textColor
                                    Layout.preferredWidth: 0
                                    text: root.tr("rules.suggestions.inbox.proposed-hosts", "Proposed names: {hosts}")
                                        .replace("{hosts}", (modelData.hosts || []).map(function(host) {
                                            return Pure.displayText((host.matchKind === "suffix" ? "*." : "") + host.match)
                                        }).join(", "))
                                    Accessible.name: text
                                }
                                // Who needs it. Each site is a button: pressing
                                // one answers "what else does this site need?".
                                // Flow is a positioner with a single-row implicit
                                // size; the Item wrapper is what the layout sees.
                                Item {
                                    Layout.fillWidth: true
                                    Layout.preferredHeight: consumersFlow.height
                                    Flow {
                                        id: consumersFlow
                                        anchors.left: parent.left
                                        anchors.right: parent.right
                                        spacing: 6
                                        Label {
                                            text: root.tr("rules.suggestions.inbox.needed-by", "Needed by:")
                                            color: root.mutedTextColor
                                            font.pixelSize: 12
                                        }
                                        Repeater {
                                            model: section._shownConsumers(modelData)
                                            delegate: ThemedButton {
                                                id: consumerButton
                                                theme: root.uiTheme
                                                font.pixelSize: 12
                                                text: Pure.displayText(modelData.hostname)
                                                    + (section._isPrimaryConsumer(modelData)
                                                        ? " · " + root.tr(
                                                            "rules.suggestions.inbox.consumer-on-primary",
                                                            "on the main connection")
                                                        : "")
                                                Accessible.role: Accessible.Button
                                                Accessible.name: text
                                                Accessible.description: root.tr(
                                                    "rules.suggestions.inbox.consumer-copy-hint",
                                                    "Right-click to copy this name to the clipboard.")
                                                HoverHandler { cursorShape: Qt.PointingHandCursor }
                                                ToolTip.visible: consumerButton.hovered
                                                ToolTip.text: (section._isPrimaryConsumer(modelData)
                                                    ? root.tr(
                                                        "rules.suggestions.inbox.consumer-on-primary-hint",
                                                        "This site goes through the main connection. If you send the address through the additional connection, this site's traffic to it goes there too.")
                                                        + " "
                                                    : "") + root.tr(
                                                        "rules.suggestions.inbox.consumer-copy-hint",
                                                        "Right-click to copy this name to the clipboard.")
                                                onClicked: section.consumerFilter = String(modelData.hostname || "")
                                                // Copying rides the right button so it cannot collide
                                                // with the left-click filter — a cell holds several
                                                // names and both actions target one of them.
                                                TapHandler {
                                                    acceptedButtons: Qt.RightButton
                                                    onTapped: section._copyConsumerName(
                                                        String(modelData.hostname || ""))
                                                }
                                            }
                                        }
                                        ThemedButton {
                                            theme: root.uiTheme
                                            flat: true
                                            font.pixelSize: 12
                                            visible: (modelData.consumers || []).length
                                                > section.consumersShownCollapsed
                                            text: section._consumersExpanded(modelData.domain)
                                                ? root.tr("action.hide-details", "Hide details")
                                                : root.tr("rules.suggestions.inbox.show-more-count",
                                                        "Show {count} more")
                                                    .replace("{count}",
                                                        String((modelData.consumers || []).length
                                                            - section.consumersShownCollapsed))
                                            Accessible.role: Accessible.Button
                                            Accessible.name: text
                                            onClicked: section._toggleConsumers(modelData.domain)
                                        }
                                    }
                                }
                            }

                            ColumnLayout {
                                Layout.alignment: Qt.AlignTop
                                spacing: 4
                                ThemedButton {
                                    theme: root.uiTheme
                                    highlighted: true
                                    visible: modelData.pendingIds.length > 0
                                    enabled: !section.managedRulesLocked
                                    text: root.tr("rules.action.send-over", "Send over {route}").replace("{route}", root.routeChoiceLabel("secondary"))
                                    Accessible.role: Accessible.Button
                                    Accessible.name: text
                                    onClicked: section._acceptIds(modelData.pendingIds)
                                }
                                // The same site in another zone: one `site.*` rule
                                // covers this zone and every other.
                                ThemedButton {
                                    id: anyZoneButton
                                    readonly property string site: Pure.autoRuleGroupAnyZoneSite(modelData)
                                    theme: root.uiTheme
                                    visible: modelData.pendingIds.length > 0 && site !== ""
                                    enabled: !section.managedRulesLocked
                                    text: root.uiRevision >= 0
                                        ? root.tr("rules.suggestions.inbox.add-any-zone", "Add {site}.*")
                                            .replace("{site}", site)
                                        : ""
                                    ToolTip.visible: hovered
                                    ToolTip.text: root.tr("rules.suggestions.inbox.any-zone",
                                        "The same site in another zone: it can be added as {site}.* instead, every zone at once.")
                                        .replace("{site}", site)
                                    Accessible.role: Accessible.Button
                                    Accessible.name: text
                                    Accessible.description: ToolTip.text
                                    onClicked: section._acceptIds(modelData.pendingIds, true)
                                }
                                // A site the user opened that kept failing: before
                                // moving it, "is it us or the site?"
                                ThemedButton {
                                    theme: root.uiTheme
                                    visible: !modelData.isApp && (modelData.hosts || []).some(
                                        function (h) { return Pure.siteOfferReach(h.signal, null) !== "" })
                                    text: root.tr("diag.conn-trace.check-site", "Check site…")
                                    Accessible.role: Accessible.Button
                                    Accessible.name: text
                                    onClicked: {
                                        var failing = (modelData.hosts || []).filter(function (h) {
                                            return Pure.siteOfferReach(h.signal, null) !== ""
                                        })
                                        root.notificationsController.checkSiteInDiagnostics(
                                            failing.length > 0 ? String(failing[0].match || "")
                                                : String(modelData.domain || ""))
                                    }
                                }
                                ThemedButton {
                                    theme: root.uiTheme
                                    visible: modelData.pendingIds.length > 0
                                    text: root.tr("rules.suggestions.inbox.action-never", "Don't suggest again")
                                    enabled: !section.managedRulesLocked
                                    Accessible.role: Accessible.Button
                                    Accessible.name: text
                                    onClicked: section._dismissIds(modelData.pendingIds)
                                }
                                ThemedButton {
                                    theme: root.uiTheme
                                    visible: modelData.dismissedIds.length > 0
                                    text: root.tr("rules.suggestions.rejected.restore", "Allow again")
                                    enabled: !section.managedRulesLocked
                                    Accessible.role: Accessible.Button
                                    Accessible.name: text
                                    onClicked: section._restoreIds(modelData.dismissedIds)
                                }
                                ThemedButton {
                                    theme: root.uiTheme
                                    text: root.tr("rules.suggestions.inbox.action-forget", "Delete")
                                    enabled: !section.managedRulesLocked
                                    ToolTip.visible: hovered
                                    ToolTip.text: root.tr("rules.suggestions.inbox.action-forget-tooltip",
                                        "Removes the record entirely, answer and all, so the address is offered again if it turns up next to your sites.")
                                    Accessible.role: Accessible.Button
                                    Accessible.name: text
                                    Accessible.description: ToolTip.text
                                    onClicked: section._forgetIds(
                                        modelData.pendingIds.concat(modelData.dismissedIds))
                                }
                            }
                        }

                        // Observed-host detail, collapsed by default. Purely
                        // informational: every action lives on the domain row
                        // above, this just explains WHICH hosts earned it.
                        ColumnLayout {
                            Layout.fillWidth: true
                            Layout.leftMargin: root.uiTheme.spacingLg
                            visible: section._isExpanded(modelData.domain)
                            spacing: root.uiTheme.spacingXxs

                            Repeater {
                                model: modelData.hosts
                                delegate: ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 0
                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: root.uiTheme.spacingSm
                                        Label {
                                            Layout.fillWidth: true
                                            wrapMode: Text.Wrap
                                            color: root.textColor
                                            textFormat: Text.PlainText
                                            text: Pure.displayText(modelData.matchKind === "suffix"
                                                ? "*." + modelData.match : modelData.match)
                                        }
                                        Label {
                                            color: root.mutedTextColor
                                            font.pixelSize: 12
                                            text: modelData.status === "dismissed"
                                                ? root.tr("rules.suggestions.table.status-dismissed", "Dismissed")
                                                : root.tr("rules.suggestions.table.status-pending", "Pending")
                                        }
                                    }
                                    Label {
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.pixelSize: 12
                                        color: root.textColor
                                        text: section._behaviorText(modelData)
                                        visible: text !== ""
                                    }
                                    // Whose name this is. A host belonging to
                                    // the site itself is worth more than one
                                    // belonging to an analytics or delivery
                                    // service, and the user asked to see the
                                    // difference rather than infer it.
                                    Label {
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.pixelSize: 12
                                        color: root.mutedTextColor
                                        text: section._ownershipText(modelData)
                                        visible: text !== ""
                                    }
                                    Label {
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.pixelSize: 12
                                        color: root.textColor
                                        textFormat: Text.PlainText
                                        text: section._lessCertainText(modelData)
                                        visible: text !== ""
                                    }
                                    Label {
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.pixelSize: 12
                                        color: root.mutedTextColor
                                        text: section._evidence(modelData)
                                        visible: text !== ""
                                    }
                                    Label {
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.pixelSize: 12
                                        color: root.mutedTextColor
                                        text: section._reachText(modelData)
                                        visible: text !== ""
                                    }
                                }
                            }
                        }
                    }
                }
            }

            ThemedButton {
                Layout.alignment: Qt.AlignHCenter
                Layout.topMargin: root.uiTheme.spacingXs
                theme: root.uiTheme
                visible: section.hiddenGroupCount > 0
                text: root.tr("rules.suggestions.inbox.show-more-count", "Show {count} more")
                    .replace("{count}", String(section.hiddenGroupCount))
                Accessible.role: Accessible.Button
                Accessible.name: text
                onClicked: section.visibleGroupLimit += 8
            }
        }
    }

    // Confirmation modal for "Clear all" -- irreversible en masse, so it gets
    // the same Cancel/confirm prompt as the rules table's own bulk delete.
    Dialog {
        id: clearAllSuggestionsConfirm
        title: root.tr("rules.suggestions.inbox.clear-all-title", "Clear all suggested addresses?")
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
                text: root.tr("rules.suggestions.inbox.clear-all-body",
                    "{count} suggestions will be forgotten together with your answers, so "
                    + "they can be offered again if they turn up beside your sites. This cannot be undone.")
                    .replace("{count}", String(section._allIds().length))
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("action.cancel", "Cancel")
                    onClicked: clearAllSuggestionsConfirm.close()
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("rules.suggestions.inbox.clear-all-confirm", "Clear all")
                    enabled: !section.managedRulesLocked
                    onClicked: {
                        clearAllSuggestionsConfirm.close()
                        section._forgetIds(section._allIds())
                        section._clearCheckedSelection()
                    }
                }
            }
        }
    }

    // Bulk actions. Same reason as the toolbar above: five buttons in one row
    // demanded more width than the window had.
    Item {
        Layout.fillWidth: true
        Layout.preferredHeight: bulkActionsFlow.height
        visible: section.checkedDomains.length > 0

        Flow {
            id: bulkActionsFlow
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            Label {
                height: addSelectedButton.height
                verticalAlignment: Text.AlignVCenter
                color: root.mutedTextColor
                text: root.tr("rules.suggestions.inbox.selected", "{count} selected")
                    .replace("{count}", String(section.checkedDomains.length))
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.suggestions.inbox.action-never", "Don't suggest again")
                enabled: !section.managedRulesLocked
                Accessible.role: Accessible.Button
                Accessible.name: text
                onClicked: section._dismissIds(section._checkedPendingIds())
            }
            ThemedButton {
                id: addSelectedButton
                theme: root.uiTheme
                highlighted: true
                enabled: !section.managedRulesLocked
                text: root.tr("rules.action.send-over", "Send over {route}").replace("{route}", root.routeChoiceLabel("secondary"))
                Accessible.role: Accessible.Button
                Accessible.name: text
                onClicked: section._acceptIds(section._checkedPendingIds())
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.suggestions.rejected.restore", "Allow again")
                enabled: !section.managedRulesLocked
                Accessible.role: Accessible.Button
                Accessible.name: text
                onClicked: section._restoreIds(section._checkedDismissedIds())
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.suggestions.inbox.action-forget", "Delete")
                enabled: !section.managedRulesLocked
                ToolTip.visible: hovered
                ToolTip.text: root.tr("rules.suggestions.inbox.action-forget-tooltip",
                    "Removes the record entirely, answer and all, so the address is offered again if it turns up next to your sites.")
                Accessible.role: Accessible.Button
                Accessible.name: text
                Accessible.description: ToolTip.text
                onClicked: {
                    section._forgetIds(section._checkedAllIds())
                    section._clearCheckedSelection()
                }
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("rules.bulk.clear-selection", "Clear (Esc)")
                Accessible.role: Accessible.Button
                Accessible.name: text
                onClicked: section._clearCheckedSelection()
            }
        }
    }
}
