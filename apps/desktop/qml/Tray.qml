import QtQuick 2.15
import Qt.labs.platform 1.1
import "components"
import "flows"
import "theme"
import "lib/pure.js" as Pure
import "lib/plurals.js" as Plurals
import "lib/rules.js" as Rules

SystemTrayIcon {
    id: tray
    visible: false

    property var context: ({})
    property string language: "en"
    property var localeCatalog: ({})
    property string statusKey: ""
    property string statusAccessibilityKey: ""
    property string statusLine: "NetRuleRouter"
    property string statusAccessibilityText: ""
    // Empty: the user never renamed the route, so `routeLabel` names it in the tray's language.
    property string routePrimaryLabel: ""
    property string routeSecondaryLabel: ""
    property string iconFileUrl: ""
    property var theme: ({ selectedMode: "system", effectiveMode: "light", systemMode: "light", systemModeDetected: false })
    // OS capability descriptor, mirrored from the main GUI context. The tray
    // polls the service on its own timers, so it has to answer "does this
    // platform have that operation" before it asks — an unregistered handler
    // refuses, and a timer asking anyway fills the service log with refusals.
    property var platformProfile: ({})
    function supports(feature) {
        if (!platformProfile || !platformProfile.supports) return true
        return platformProfile.supports[feature] !== false
    }
    readonly property bool localNetworksSupported: supports("localNetworkExceptions")
    readonly property bool blockNoticesSupported: supports("blockNotices")
    property var primaryActions: []
    property var quickActions: []
    // User preference "show notifications". The tray is the surface that raises
    // unsolicited windows, so it has to honour it. Read from the launch context,
    // then followed from the window's presence file (`_followWindowNoticePrefs`);
    // missing from an older context file means "on", the shipped default.
    property bool showNotifications: true
    /// Per-kind mute for the suggestions stripe, under `showNotifications`.
    /// Same source; absent means "on".
    property bool notifySuggestionChanges: true
    /// Per-kind mute for the "connection blocked" notice, and whether that
    /// notice may name the destination at all. Same source.
    property bool notifyBlockNotices: true
    property bool hideBlockNoticeAddresses: false
    /// Per-kind mute for the "a rule is set on both routes" notice. Same source.
    property bool notifyRuleDuplicates: true
    /// Whole-window opacity of the notice, in percent (Settings → General).
    property int noticeOpacityPercent: 100
    property int autoCloseMs: 0
    property var autoCloseTimer: null

    // Pause state is now driven by service push
    // events (RoutingPauseStateChanged) plus an initial fetch on startup.
    // The toggle round-trips through `rpcRoutingPauseToggle`; the resulting
    // push event flips this property and `iconSource` swaps to the cached
    // grayscale variant prepared by `nrrNativeBridge.prepareTrayGrayscaleIcon`.
    property bool routingPaused: false
    /// When a timed pause ends (epoch ms, -1 for none) and whether it ends with
    /// the service's next start.
    property double _pauseResumesAtMs: -1
    property bool _pauseUntilRestart: false
    property double _pauseNowMs: Date.now()
    /// "12 min left" / "until restart"; "" for a pause without a term.
    function _pauseLeftText() {
        if (!routingPaused) return ""
        if (_pauseUntilRestart) return tr("routing.pause.until-restart", "until restart")
        if (!(_pauseResumesAtMs >= 0)) return ""
        var left = Rules.overrideRemaining(_pauseResumesAtMs, _pauseNowMs)
        return tr("rules.override.left." + left.kind, left.kind)
            .replace("{count}", String(left.count))
    }
    function _takePauseTerm(source) {
        var at = source ? source["resumes-at-ms"] : undefined
        _pauseResumesAtMs = routingPaused && at !== undefined && at !== null ? Number(at) : -1
        _pauseUntilRestart = routingPaused && !!source && source["until-restart"] === true
        _pauseNowMs = Date.now()
    }
    property string grayscaleIconUrl: ""
    readonly property bool bridgeAvailable: typeof nrrNativeBridge !== "undefined"
        && nrrNativeBridge !== null
        && typeof nrrNativeBridge.rpcRoutingPauseGet === "function"

    readonly property string actionMarker: "NRR_TRAY_ACTION:"
    // Resolved by the launcher beside the binary, as in Main.qml.
    property string assetsRootUrl: ""
    function assetUrl(relative) { return assetsRootUrl === "" ? "" : assetsRootUrl + "/" + relative }
    readonly property string appIconSource: assetUrl("icons/app/icon-64.png")

    // Correlation-id RPC transport (pending-callback table + GC timer + bridge
    // forwarders), shared with the main window via flows/RpcTransport. Held in a
    // property because SystemTrayIcon has no default property to host a child
    // QtObject; the collector timer inside RpcTransport runs regardless.
    property var rpc: RpcTransport {
        bridge: nrrNativeBridge
        answerDeadlines: (typeof nrrLaunchContext !== "undefined" && nrrLaunchContext)
            ? (nrrLaunchContext.rpcAnswerDeadlines || null) : null
    }
    // Full reset / close-everything poll.
    property var shutdownPollTimer: null

    // Colour/spacing tokens for the tray's own prompt windows. The launch
    // context only carries the resolved theme SLUGS (`theme.effectiveMode`),
    // not the token set the main window builds, so the tray instantiates its
    // own ThemeTokens from that slug. Held in a property for the same reason
    // `rpc` is: SystemTrayIcon has no default property.
    property var uiTheme: ThemeTokens {
        themeMode: String((tray.theme || {}).effectiveMode || "light")
        fontScalePercent: tray.fontScalePercent
        systemFont: tray.systemFont
    }
    // The window's text size and font, from the launch context and then from
    // the presence file the window keeps current.
    property int fontScalePercent: 100
    property string systemFont: "system-default"

    // Generic tray prompt window. A SystemTrayIcon balloon cannot carry
    // buttons, so every tray notification that needs a decision is rendered
    // by this window. It is content-free — the caller injects the strings and
    // the action ids, and gets one `actionTriggered` back.
    // Built on the first notice and kept: an idle tray that never built a window
    // never loads the system font collection (~20 MB). Null until then.
    property var promptWindow: null
    property Component _promptWindowComponent: Component {
        TrayPromptWindow {
            theme: tray.uiTheme
            // Localized once, on the shared instance: the corner close box belongs
            // to the window, not to whichever notification is occupying it.
            closeAccessibleText: tray.tr("action.close", "Close")
            copyLabel: tray.tr("action.copy", "Copy")
            opacityPercent: tray.noticeOpacityPercent
            copiedLabel: tray.tr("action.copied", "Copied")
            onActionTriggered: function(actionId, selectedIndexes) {
                tray._onPromptAction(actionId, selectedIndexes)
            }
            onRetired: tray._onPromptRetired()
        }
    }
    function _presentPrompt(config) {
        if (!promptWindow) promptWindow = _promptWindowComponent.createObject(tray)
        if (!promptWindow) return false
        promptWindow.present(config)
        return promptWindow.visible === true
    }

    // ── One window, several things wanting it ────────────────────────────────
    //
    // Only one notice can be on screen, and for a while the rule was simply
    // "someone else is up, say nothing". That lost a whole session's worth of
    // notices behind a single window nobody could see. Held-back notices now
    // wait their turn instead.

    /// How long a notice that asks a question may hold the surface. Generous —
    /// the user may be reading it — but finite: while it is up, everything
    /// behind it waits, and a window nobody answers must not cost a session.
    readonly property int _promptAutoRetireMs: 300000

    /// Pending notices as `{ kind, show }`. Kind is the dedup key: a second
    /// external address supersedes the first, a second batch of suggestions is
    /// the same request re-run.
    property var _noticeQueue: []
    /// Beyond this the oldest is dropped. A backlog longer than this is not a
    /// queue, it is a machine that spent the day unattended.
    readonly property int _noticeQueueCap: 4

    /// Show now, or line up behind whatever is on screen. `fromUser`: the
    /// answer to the user's own pick in the menu, which goes ahead of
    /// background notices and is never the one the cap drops.
    function _presentOrQueue(kind, show, fromUser) {
        // Started for one card: nothing else is said before the tray leaves.
        if (_noticeSite !== "" && kind !== "site-not-opening" && kind !== "tray-add-rule") return
        if (!promptWindow || !promptWindow.visible) {
            show()
            return
        }
        var queued = Pure.noticeQueueWith(_noticeQueue,
            { kind: kind, show: show, user: fromUser === true }, _noticeQueueCap)
        _noticeQueue = queued
        console.log("tray notice:", kind, "queued behind the notice on screen —",
            queued.length, "waiting")
    }

    /// Settling delay between a notice coming down and the next one going up.
    /// Closing the window and re-showing it inside one event-loop pass trips an
    /// assertion in Qt's window-update path (`hasPendingUpdateRequest`), which
    /// takes the tray process down — the same family as the re-show assert in
    /// `TrayPromptWindow.present`. `Qt.callLater` is not enough separation: it
    /// still runs before the platform window has finished coming down.
    property Timer _drainTimer: Timer {
        interval: 250
        repeat: false
        onTriggered: tray._drainNoticeQueue()
    }
    function _scheduleDrain() { _drainTimer.restart() }

    /// Offer the next held-back notice. Called whenever the window frees up.
    function _drainNoticeQueue() {
        if (_noticeQueue.length === 0) return
        if (promptWindow && promptWindow.visible) return
        var next = _noticeQueue[0]
        _noticeQueue = _noticeQueue.slice(1)
        console.log("tray notice: offering the held-back", next.kind)
        next.show()
    }

    /// The window came down without an answer. Whatever it was carrying is
    /// undecided — clear the per-notice state so a later offer is not treated
    /// as a reply to it, then let the queue move.
    function _onPromptRetired() {
        _activeNoticeId = ""
        _addRuleUndo = null
        _autoRuleActiveIds = []
        _autoRuleDeclineIds = []
        _autoRuleReviewSerial = -1
        _autoRuleSiteById = ({})
        // Unanswered: the sites it told of wait their day.
        _siteHostsOnScreen = []
        _enforcementNoticeKind = ""
        _noticeMuteKind = ""
        _silenceChoiceReplacedOffer = false
        _verifyVerdictOnScreen = false
        // An unanswered confirmation leaves the level as it was.
        _leakConfirmLevel = ""
        if (_blockNoticeListIsCurrent()) _quietShownBlockNotices("dns-lockdown")
        _blockNoticeShown = []
        _blockNoticeRows = []
        _blockNoticeListSerial = -1
        _scheduleDrain()
        _scheduleBlockNoticeBatch()
    }

    // ── "Don't show…" for whole notice kinds ─────────────────────────────────
    //
    // Kept by the service beside the block mutes, per user, so the main window
    // honours the same answer and Settings lifts both from one list.

    /// Last `block-notices.mutes.list` answer and when it came.
    property var _noticeMutes: []
    property double _noticeMutesReadAtMs: 0
    /// Kind the chooser on screen is about.
    property string _noticeMuteKind: ""

    function _refreshNoticeMutes(onDone) {
        var corr = (rpc && typeof rpc.rpcBlockNoticeMutesList === "function")
            ? rpc.rpcBlockNoticeMutesList() : ""
        if (!corr || corr === "") {
            if (onDone) onDone()
            return
        }
        rpc.registerRpcCallback(corr, function(ok, p) {
            if (ok && p) {
                tray._noticeMutes = p.mutes || []
                tray._noticeMutesReadAtMs = Date.now()
            }
            if (onDone) onDone()
        })
    }

    function _noticeMutedNow(kind) {
        return Pure.noticeKindMuted(_noticeMutes, kind, Date.now())
    }

    /// Run `proceed` unless the user silenced `kind`. Read afresh: the main
    /// window's Settings may have lifted the mute, and nothing tells the tray.
    /// A lost answer leaves the last list in charge.
    function _whenNoticeAllowed(kind, proceed) {
        _refreshNoticeMutes(function() {
            if (tray._noticeMutedNow(kind)) {
                console.log("tray notice:", kind, "suppressed — the user muted it")
                return
            }
            proceed()
        })
    }

    /// `_presentOrQueue` for a kind the user may silence. Checked again when its
    /// turn comes: it may have queued behind the chooser that muted it.
    function _offerNotice(kind, queueKind, show) {
        _whenNoticeAllowed(kind, function() {
            tray._presentOrQueue(queueKind, function() {
                if (tray._noticeMutedNow(kind)) {
                    tray._scheduleDrain()
                    return
                }
                show()
            })
        })
    }

    function _noticeMuteAction(kind) {
        return {
            label: tr("action.dont-show", "Don't show…"),
            actionId: "notice-mute:" + kind,
            keepsOpen: true
        }
    }

    function _showNoticeMuteChoice(kind, name) {
        _noticeMuteKind = kind
        _presentPrompt({
            titleText: tr("tray.notice-mute.title", "Stop showing this notification?"),
            bodyText: tr("tray.notice-mute.body",
                    "\"{name}\" will not appear for as long as you choose.")
                .replace("{name}", name)
                + " " + tr("tray.mute.lift-hint",
                    "Mutes can be lifted later in Settings, Notifications."),
            primaryAction: {
                label: tr("label.duration.for-a-day", "For a day"),
                actionId: "notice-mute-1d",
                accent: false
            },
            secondaryAction: {
                label: tr("label.duration.for-7-days", "For 7 days"),
                actionId: "notice-mute-7d"
            },
            tertiaryAction: {
                label: tr("label.duration.for-30-days", "For 30 days"),
                actionId: "notice-mute-30d"
            },
            extraActions: [{
                label: tr("label.duration.forever", "Forever"),
                actionId: "notice-mute-forever"
            }],
            // Closing the chooser is not an answer — it must not pick a length.
            dismissActionId: "notice-mute-cancel",
            autoRetireMs: _promptAutoRetireMs
        })
    }

    function _applyNoticeMute(choice) {
        var req = Pure.noticeMuteRequest(_noticeMuteKind, choice, Date.now())
        _noticeMuteKind = ""
        if (req === null || !rpc || typeof rpc.rpcBlockNoticeMutesSet !== "function") return
        // Held locally at once: a notice of this kind queued behind the chooser
        // takes its turn before the service answers.
        _noticeMutes = _noticeMutes.concat([req])
        var corr = rpc.rpcBlockNoticeMutesSet(req)
        rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
            if (!ok) {
                console.warn("notice mute set failed:", code, msg)
                return
            }
            tray._noticeMutes = (p && p.mutes) || []
            tray._noticeMutesReadAtMs = Date.now()
            tray._recordIntent({ "namespace": "notice-mutes", "value": tray._noticeMutes })
        })
    }

    // Shared record of answered notifications. Every notice the tray raises
    // carries a state-derived id: the tray does not re-offer an id that was
    // answered here or in the main window, and a decision taken in the window
    // takes down whatever the tray currently has on screen.
    property var noticeLedger: NotificationLedger {
        onDecidedElsewhere: function(noticeId) { tray._onNoticeDecidedElsewhere(noticeId) }
    }
    /// Ledger id of the notice currently occupying `promptWindow`; "" when it
    /// is showing nothing, or something with no id of its own.
    property string _activeNoticeId: ""

    // Read-only view of what the main window published: whether it is running
    // and focused, and which files back the user's rules.
    property var guiPresence: GuiPresence {}
    property var readableToolTips: ReadableToolTips {}
    property var _sharedNoticeOwned: ({})
    // Until the shared file has been read, an older GUI presence snapshot is
    // not evidence that addresses may be shown.
    property bool _sharedPrivacyUnreadable: true
    property bool _localPrivacyUnreadable: false
    readonly property bool effectiveHideBlockNoticeAddresses: hideBlockNoticeAddresses || _sharedPrivacyUnreadable || _localPrivacyUnreadable
    function _noticeValues() {
        return { showNotifications: showNotifications, notifySuggestionChanges: notifySuggestionChanges,
                 notifyBlockNotices: notifyBlockNotices, notifyRuleDuplicates: notifyRuleDuplicates,
                 hideBlockNoticeAddresses: hideBlockNoticeAddresses }
    }
    function _applyNoticeValues(n) {
        showNotifications = n.showNotifications
        notifySuggestionChanges = n.notifySuggestionChanges
        notifyBlockNotices = n.notifyBlockNotices
        notifyRuleDuplicates = n.notifyRuleDuplicates
        hideBlockNoticeAddresses = n.hideBlockNoticeAddresses
    }
    // The bound files in the user's settings file: once the window is gone, a
    // set bound in the terminal is where the tray's file work goes.
    property var userSettingsFollower: UserSettingsFollower {
        rpc: tray.rpc
        // Keep the launcher's baseline in step, so changing a name back to
        // what the tray started with is still delivered as a change.
        adopt: true
        onFollowed: function(preferences, rulesFiles) {
            tray.guiPresence.sharedBound = rulesFiles
            var names = Pure.sharedRouteLabels(tray.routePrimaryLabel, tray.routeSecondaryLabel, preferences)
            tray.routePrimaryLabel = names.primary
            tray.routeSecondaryLabel = names.secondary
            var notices = Pure.sharedDesktopNotices(tray._noticeValues(), preferences, tray._sharedNoticeOwned)
            tray._sharedNoticeOwned = notices.owned
            tray._applyNoticeValues(notices.values)
        }
        onAnswered: function(payload) {
            tray._sharedPrivacyUnreadable = Pure.privacyUnreadableAfter(tray._sharedPrivacyUnreadable, payload)
            if (payload && payload.changed === true) tray._localPrivacyUnreadable = payload["privacy-read-only"] === true
            if (payload && payload.changed === true && payload["notice-preferences"]) {
                var notices = Pure.sharedDesktopNotices(tray._noticeValues(), payload["notice-preferences"], tray._sharedNoticeOwned)
                tray._sharedNoticeOwned = notices.owned
                tray._applyNoticeValues(notices.values)
            }
        }
    }

    // Notification settings changed in the window after this tray started.
    // A snapshot older than the tray is what the launch context already holds.
    readonly property double _startedAtMs: Date.now()
    property double _noticePrefsTakenAt: 0
    property double _presenceMtime: -1
    property Timer _noticePrefsWatch: Timer {
        interval: 5000
        running: true
        repeat: true
        onTriggered: tray._followWindowNoticePrefs()
    }

    function _followWindowNoticePrefs() {
        var path = guiPresence._resolvePath()
        if (path === "" || typeof nrrNativeBridge === "undefined" || nrrNativeBridge === null
                || typeof nrrNativeBridge.statFile !== "function") return
        var stat = nrrNativeBridge.statFile(path)
        var mtime = stat && stat.exists ? Number(stat.mtime) : -1
        if (mtime === _presenceMtime) return
        _presenceMtime = mtime
        _takeNoticePrefs(guiPresence.read())
    }

    function _takeNoticePrefs(presence) {
        var incoming = presence ? presence.notices : null
        if (!incoming || presence.at <= _startedAtMs || presence.at <= _noticePrefsTakenAt) return
        var n = Object.assign({}, incoming, Pure.windowDesktopNotices(_noticeValues(), _sharedNoticeOwned, incoming))
        _noticePrefsTakenAt = presence.at
        _takeAppearance(presence.appearance)
        showNotifications = n.showNotifications
        notifySuggestionChanges = n.notifySuggestionChanges
        notifyBlockNotices = n.notifyBlockNotices
        notifyRuleDuplicates = n.notifyRuleDuplicates
        hideBlockNoticeAddresses = n.hideBlockNoticeAddresses
        noticeOpacityPercent = n.trayNoticeOpacityPercent
    }

    // File-vs-service rules comparison, the tray's own. See `RulesDriftWatch`.
    property var rulesDriftWatch: RulesDriftWatch {
        rpc: tray.rpc
        presence: tray.guiPresence
        // Nothing to compare against while the service is not running (4 ==
        // Running), and nothing to say at all when the user turned notices off.
        enabled: tray.showNotifications && tray.bridgeAvailable
            && tray.serviceStatus === 4
        onDriftDetected: function(details) { tray._onRulesDriftDetected(details) }
        onDriftCleared: tray._onRulesDriftCleared()
    }

    // Writes the linked rules files when the SERVICE authored a rule and no
    // window is up to do it. See `TrayBoundFileWriter`.
    property var boundFileWriter: TrayBoundFileWriter {
        rpc: tray.rpc
        presence: tray.guiPresence
        follower: tray.userSettingsFollower
        os: tray.platformProfile.os || ""
        textSource: tray
    }

    // ── "Add rule…" ──────────────────────────────────────────────────────────
    //
    // With the main window up, its own form takes the rule, into the table the
    // user is looking at. Without it, the same form opens in a small window of
    // the tray's own and the rule goes straight to the service.

    property var rulesSubmitter: RulesSubmitter {
        rpc: tray.rpc
        onBaseRevisionMoved: function(base) { baseRevision = base }
    }
    property Component _addRuleWindowComponent: Component { TrayRuleWindow {} }
    /// Made on demand and dropped once closed with no rule on its way.
    property var _addRuleWindow: null

    function openAddRule() {
        // A window closed to the tray is still running, hidden; raising it for
        // a quick add is what the tray's own form is for.
        if (guiPresence.read().windowVisible) {
            triggerAction("add-rule")
            return
        }
        var w = _ensureAddRuleWindow()
        if (w) w.present()
    }

    function _ensureAddRuleWindow() {
        if (!_addRuleWindow) {
            var w = _addRuleWindowComponent.createObject(tray, { trayHost: tray })
            if (!w) return null
            w.released.connect(function() {
                if (tray._addRuleWindow === w) tray._addRuleWindow = null
                Qt.callLater(function() { w.destroy() })
            })
            _addRuleWindow = w
        }
        return _addRuleWindow
    }

    // ── One card while the tray is otherwise closed ──────────────────────────
    //
    // The service starts the tray with `--nrr-notice-site=<host>` when a site
    // the user opened does not open over the main route and nothing of theirs
    // is running to say so. No icon: the card, its answer, and the tray leaves.

    property string _noticeSite: ""
    property bool _noticeShown: false
    property bool _noticeWritePending: false
    property double _noticeModeStartedAt: 0
    readonly property int _noticeModeLimitMs: 600000
    /// How long a card the mutes held back is waited for.
    readonly property int _noticeModeQuietMs: 15000

    function _readNoticeSite() {
        var flag = "--nrr-notice-site="
        var args = Qt.application.arguments
        for (var i = 0; i < args.length; i += 1) {
            var a = String(args[i])
            if (a.indexOf(flag) !== 0) continue
            var host = a.slice(flag.length)
            // The launcher passes only a plain host; anything else is not ours.
            if (host.length <= 253 && /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host)) return host
        }
        return ""
    }

    // ── When a card about a site that does not open may show ─────────────────
    //
    // One rule for the tray started for one card and a running tray
    // (`siteNoticeDue`, the service's too), kept in the notice ledger both
    // tray processes share so each holds the other to it.

    readonly property string _siteShownAnyId: "site-notice-shown"
    function _siteShownId(host) { return "site-notice-shown:" + host }
    function _siteAnsweredId(host) { return "site-notice-answered:" + host }
    /// Sites the prompt on screen is telling of, answered by its buttons.
    property var _siteHostsOnScreen: []

    // Pacing is a short wait, not a dependency on the service's next push.
    // Keep one pending retry; repeated pushes must not restart its deadline.
    property Timer _siteNoticeRetryTimer: Timer {
        interval: Pure.SITE_NOTICE_GAP_MS
        repeat: false
        onTriggered: {
            if (tray._noticeSite !== "") {
                tray._showSiteNotice()
            } else {
                tray._autoRuleOnlySitesNotOpening = true
                tray._refreshNoticeMutes(function() { tray._fetchAutoRuleCandidates() })
            }
        }
    }

    /// Whether a card about `host` may show now; the mutes as last read.
    function _siteNoticeDue(host, updatingReview) {
        var shown = noticeLedger.decidedAt(_siteShownId(host))
        var answered = noticeLedger.decidedAt(_siteAnsweredId(host))
        return Pure.siteNoticeDue(_noticeMutedNow("site-not-opening"),
            updatingReview ? null : (noticeLedger.decidedAt(_siteShownAnyId) || null),
            shown || null,
            answered > 0 && answered >= shown,
            Date.now())
    }

    function _recordSitesShown(hosts) {
        var ids = [_siteShownAnyId]
        for (var i = 0; i < hosts.length; i += 1) ids.push(_siteShownId(hosts[i]))
        noticeLedger.recordAll(ids)
        _siteHostsOnScreen = hosts.slice()
    }

    function _recordSitesAnswered() {
        if (_siteHostsOnScreen.length > 0)
            noticeLedger.recordAll(_siteHostsOnScreen.map(_siteAnsweredId))
        _siteHostsOnScreen = []
    }

    /// The card's words for `reach` (`siteOfferReach`): only as sure as the
    /// probe of the additional route made it.
    function _siteNoticeBody(host, reach) {
        var shown = Pure.displayText(host)
        return reach === "confirmed"
            ? tr("tray.site-not-opening.body-confirmed",
                "{host} keeps failing on the main connection. The connection check passed over the additional connection; page loading has not been verified.")
                .replace("{host}", shown)
            : tr("tray.site-not-opening.body-unconfirmed",
                "{host} does not open over the main connection; the additional connection may help.")
                .replace("{host}", shown)
    }

    /// What the additional route was found to do for `host`, from the offers
    /// the service holds; "unconfirmed" when that cannot be read.
    function _siteReachThen(host, done) {
        var corr = (rpc && typeof rpc.rpcAutoRuleCandidatesList === "function")
            ? rpc.rpcAutoRuleCandidatesList() : ""
        if (!corr) {
            done("unconfirmed")
            return
        }
        rpc.registerRpcCallback(corr, function(ok, payload) {
            var list = (ok && payload && payload.candidates) || []
            for (var i = 0; i < list.length; i += 1) {
                var c = list[i] || {}
                if (String(c["proposed-match"] || "") !== host) continue
                var reach = Pure.siteOfferReach(c.signal, c["secondary-reach"])
                if (reach !== "") {
                    done(reach, [String(c.id || "")])
                    return
                }
            }
            done("unconfirmed")
        })
    }

    function _showSiteNotice() {
        _noticeModeStartedAt = Date.now()
        _noticeModeWatch.start()
        _refreshNoticeMutes(function() {
            if (!showNotifications || !notifySuggestionChanges
                    || tray._noticeMutedNow("site-not-opening")) {
                tray._reportDiscoveryForSite(tray._noticeSite, "hidden", "notifications-muted")
                return
            }
            if (!tray._siteNoticeDue(tray._noticeSite)) {
                console.log("tray notice: site-not-opening held back — told within its window")
                tray._reportDiscoveryForSite(tray._noticeSite, "deferred", "notification-pacing")
                if (!tray._siteNoticeRetryTimer.running) tray._siteNoticeRetryTimer.start()
                return
            }
            tray._siteReachThen(tray._noticeSite, function(reach, ids) {
                tray._showSiteNoticeCard(reach, ids)
            })
        })
    }

    function _showSiteNoticeCard(reach, ids) {
        if (promptWindow && promptWindow.visible)
            _reportDiscovery(ids, "deferred", "client-busy")
        _presentOrQueue("site-not-opening", function() {
            if (!showNotifications || !notifySuggestionChanges
                    || tray._noticeMutedNow("site-not-opening")) {
                tray._reportDiscovery(ids, "hidden", "notifications-muted")
                tray._scheduleDrain()
                return
            }
            if (!tray._siteNoticeDue(tray._noticeSite)) {
                tray._reportDiscovery(ids, "deferred", "notification-pacing")
                if (!tray._siteNoticeRetryTimer.running) tray._siteNoticeRetryTimer.start()
                tray._scheduleDrain()
                return
            }
            var shown = _presentPrompt({
                titleText: tr("tray.site-not-opening.title", "A site does not open"),
                bodyText: tray._siteNoticeBody(tray._noticeSite, reach),
                primaryAction: {
                    label: tr("tray.site-not-opening.add", "Add rule"),
                    actionId: "site-not-opening-add",
                    accent: true
                },
                secondaryAction: {
                    label: tr("tray.site-not-opening.mute", "Don't report again"),
                    actionId: "site-not-opening-mute"
                },
                dismissActionId: "site-not-opening-dismiss",
                autoRetireMs: _promptAutoRetireMs
            })
            if (shown) {
                tray._noticeShown = true
                tray._recordSitesShown([tray._noticeSite])
                tray._reportDiscovery(ids, "delivered", "shown")
            } else {
                tray._reportDiscovery(ids, "deferred", "client-busy")
            }
        })
    }

    function _reportDiscovery(ids, state, reason) {
        if (!rpc || typeof rpc.rpcAutoRuleDiscoveryFeedback !== "function") return
        var bounded = (ids || []).filter(function(id) {
            return typeof id === "string" && id !== "" && id.length <= 128
        }).slice(0, 50)
        if (bounded.length === 0) return
        var corr = rpc.rpcAutoRuleDiscoveryFeedback({
            "ids": bounded, "state": state, "reason": reason
        })
        if (corr) rpc.registerRpcCallback(corr, function() {})
    }

    function _reportDiscoveryForSite(host, state, reason) {
        if (!rpc || typeof rpc.rpcAutoRuleCandidatesList !== "function") return
        var corr = rpc.rpcAutoRuleCandidatesList()
        if (!corr) return
        rpc.registerRpcCallback(corr, function(ok, payload) {
            if (!ok || !payload) return
            var ids = (payload.candidates || []).filter(function(row) {
                return Pure.siteOfferReach(String(row.signal || ""), row["secondary-reach"]) !== ""
                    && String(row["proposed-match"] || "") === host
            }).map(function(row) { return String(row.id || "") })
            tray._reportDiscovery(ids, state, reason)
        })
    }

    /// Mutes `kind` until lifted in Settings, without the duration chooser.
    function _muteNoticeForGood(kind) {
        var req = Pure.noticeMuteRequest(kind, "forever", Date.now())
        if (req === null || !rpc || typeof rpc.rpcBlockNoticeMutesSet !== "function") return
        var corr = rpc.rpcBlockNoticeMutesSet(req)
        if (!corr) return
        _noticeWritePending = true
        rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
            tray._noticeWritePending = false
            if (!ok) console.warn("notice mute set failed:", code, msg)
        })
    }

    function _onSiteNoticeAction(action) {
        // Closing the card is no answer: the site waits its day.
        if (action === "site-not-opening-dismiss") _siteHostsOnScreen = []
        else _recordSitesAnswered()
        if (action === "site-not-opening-add") {
            var w = _ensureAddRuleWindow()
            if (w) w.presentFor(_noticeSite, "secondary")
        } else if (action === "site-not-opening-mute") {
            _muteNoticeForGood("site-not-opening")
        }
    }

    /// Leaves once nothing of the card is left: the card, the rule form, the
    /// add's own notice and the mute on its way. Bounded either way.
    property Timer _noticeModeWatch: Timer {
        interval: 1000
        repeat: true
        onTriggered: {
            var busy = (tray.promptWindow && tray.promptWindow.visible)
                || tray._addRuleWindow !== null || tray._noticeWritePending
            var waited = Date.now() - tray._noticeModeStartedAt
            if ((tray._noticeShown && !busy) || waited > tray._noticeModeLimitMs
                    || (!tray._noticeShown && waited > tray._noticeModeQuietMs))
                Qt.quit()
        }
    }

    /// How long the notice of an add offers to take it back.
    readonly property int _addRuleUndoMs: 15000
    /// What the add on screen can be taken back with, while its notice is up.
    property var _addRuleUndo: null

    /// What became of a rule added from the tray's own form. `undo`
    /// (`Rules.additionUndoRecord`) puts an "Undo" on the notice.
    /// `awaitsConfirmation`: the rule waits in the window's rules list, so the
    /// notice offers the way there.
    function noteAddRuleOutcome(bodyText, undo, awaitsConfirmation) {
        var canUndo = !!undo && ((undo.added || []).length + (undo.moved || []).length) > 0
        _presentOrQueue("tray-add-rule", function() {
            tray._addRuleUndo = canUndo ? undo : null
            _presentPrompt({
                titleText: tr("tray.add-rule.title", "Add rule"),
                bodyText: bodyText,
                primaryAction: canUndo
                    ? { label: tr("action.undo", "Undo"), actionId: "tray-add-rule-undo" }
                    : null,
                secondaryAction: awaitsConfirmation === true
                    ? { label: tr("action.open-rules", "Open rules"), actionId: "tray-add-rule-open-rules" }
                    : null,
                dismissActionId: "tray-add-rule-dismiss",
                autoRetireMs: canUndo ? _addRuleUndoMs : _infoNoticeMs
            })
        }, true)
    }

    /// "Undo" on the notice: one more ordinary apply, made by the add form.
    function _undoAddRule() {
        var undo = _addRuleUndo
        _addRuleUndo = null
        if (!undo) return
        var w = _ensureAddRuleWindow()
        if (w) w.undoAddition(undo)
    }

    // Service status snapshot for icon + menu state.
    // Updated by a 10-second polling Timer (see Component.onCompleted)
    // calling `nrrServiceController.refreshStatus()`. The integer
    // mirrors `NrrServiceController::Status` (0=Unknown, 1=NotInstalled,
    // 2=Stopped, 3=StartPending, 4=Running, 5=StopPending).
    property int serviceStatus: 0

    function _serviceStatusSlug(status) {
        switch (parseInt(status)) {
            case 4: return "running"
            case 2: return "stopped"
            case 3: return "pending"
            case 5: return "pending"
            case 1: return "not-installed"
            default: return "unknown"
        }
    }

    function applyTrayIcon() {
        var base = iconFileUrl !== "" ? iconFileUrl : appIconSource
        if (routingPaused && bridgeAvailable) {
            if (grayscaleIconUrl === "") {
                grayscaleIconUrl = nrrNativeBridge.prepareTrayGrayscaleIcon(base)
            }
            icon.source = grayscaleIconUrl !== "" ? grayscaleIconUrl : base
            return
        }
        // Overlay a colored status dot when the service
        // bridge is available. Falls through to the unadorned base icon
        // when the bridge isn't wired (preview / tray-only builds).
        if (bridgeAvailable
                && typeof nrrNativeBridge.prepareTrayStatusIcon === "function") {
            var slug = _serviceStatusSlug(serviceStatus)
            var statusIcon = nrrNativeBridge.prepareTrayStatusIcon(base, slug)
            icon.source = statusIcon !== "" ? statusIcon : base
        } else {
            icon.source = base
        }
    }

    onRoutingPausedChanged: { applyTrayIcon(); refreshTooltip() }
    onServiceStatusChanged: {
        applyTrayIcon()
        refreshTooltip()
        // A service that just came up has an enforcement state we have not read
        // yet; one that went away invalidates what we read before.
        if (serviceStatus === 4) {
            // A stored pause is not pushed on connect; a tray that started
            // before the service would show the rules on until the pause ends.
            _refreshRoutingPaused()
            _refreshEnforcementState()
            verifyVerdicts.refresh()
            // The service pushes only a count that changed, so a tray that
            // starts after it reads the number once.
            _refreshAutoRulePendingCount()
        } else {
            _enforcementKnown = false
        }
        _onServiceStateForLoss()
    }

    // Single demux point for every server-pushed status event the tray cares
    // about. Unknown kinds are dropped silently — the service appends variants
    // and an older tray must keep working.
    //
    // The entry log is not noise: this is the last hop of the push path, and
    // without it "the event never reached the tray" and "the tray received it
    // and decided to stay quiet" look identical in the log.
    function handlePushEvent(subscriptionId, eventId, event) {
        if (!event) {
            console.log("tray push: empty frame ignored, id", eventId)
            return
        }
        var type = String(event.type)
        console.log("tray push:", type, "id", eventId)
        switch (type) {
            case "routing-pause-state-changed":
                routingPaused = !!event.paused
                _takePauseTerm(event)
                break
            case "auto-rule-candidates-changed":
                _onAutoRuleCandidatesChanged(event)
                break
            case "link-keeps-dropping":
                _onLinkKeepsDropping(event)
                break
            case "secondary-external-address-observed":
                _onSecondaryExternalAddress(event)
                break
            case "secondary-external-address-cleared":
                _withdrawSecondaryExternal()
                break
            case "verify-verdicts-changed":
                verifyVerdicts.refresh()
                break
            case "block-notice-raised":
                _onBlockNoticeRaised(event)
                break
            case "enforcement-status-changed":
                _onEnforcementStatusChanged(event)
                break
            case "routes-held-by-another-user":
                _onRoutesHeldByAnotherUser(event)
                break
            case "traffic-carried-by-another-user":
                _onTrafficCarriedByAnotherUser(event)
                break
            case "unassigned-tunnel-detected":
                _onUnassignedTunnel(event)
                break
            case "local-network-too-wide":
                _onLocalNetworkTooWide(event)
                break
            case "additional-connection-moved":
                _onAdditionalConnectionMoved(event)
                break
            case "rule-duplicates-detected":
                _onRuleDuplicatesDetected(event)
                break
            case "rule-overrides-changed":
                _onRuleOverridesEnded(event)
                break
            case "system-dns-not-restored":
                _onSystemDnsReading(true)
                break
            case "rules-book-unreadable":
                _onRulesBookReading(event.unreadable === true)
                break
            case "adapters-changed":
                _checkForwarded()
                _maybeOfferVpnClient()
                break
            case "app-rule-learning-destinations":
                _onAppRuleLearning(event)
                break
            case "vpn-client-awaiting-confirmation":
                _onVpnClientAwaitingConfirmation(event)
                break
            case "vpn-gateway-awaiting-confirmation":
                _onVpnGatewayAwaitingConfirmation(event)
                break
            case "protection-coverage-changed":
                _onProtectionCoverageChanged(event)
                break
            case "push-gap":
                _onPushGap()
                break
            case "revision-status-changed":
                // Any writer, not a list of them: with the window closed the
                // linked files follow the rules in force from here.
                boundFileWriter.mirrorServiceIntoFiles()
                _refreshEnforcementState()
                break
            case "mutation-progress":
                // A finished mutation is the usual way a rules divergence
                // appears or disappears; re-compare now instead of leaving a
                // resolved question on screen until the next poll.
                if (String(event.phase || "") === "completed") {
                    // Whoever writes the files — this tray or the window — has
                    // not finished yet. Asking the user to save what the app is
                    // already saving is the "why am I being asked?" report.
                    _rulesDriftQuietUntilMs = Date.now() + _rulesDriftPostMutationQuietMs
                    // An auto-rule the service authored is a change the user
                    // never made in a file — mirror it before the comparison
                    // runs, or the drift watch reports the app's own work back
                    // to the user as a divergence.
                    if (String(event["correlation-id"] || "")
                            .indexOf("auto-rules-") === 0) {
                        boundFileWriter.mirrorServiceIntoFiles()
                    }
                    Qt.callLater(rulesDriftWatch.check)
                    _refreshEnforcementState()
                }
                break
            default:
                break
        }
    }

    // ── Auto-rule suggestions ────────────────────────────────────────────────
    //
    // While the user browses, the service notices the extra hosts a routed site
    // needs (its CDN and friends) and — in "suggest" mode, the default — parks
    // them as candidates and pushes `auto-rule-candidates-changed`. The tray
    // fetches the list and offers it in the generic prompt window: add them,
    // always add them from now on, open the rules screen, or never suggest
    // these again.

    /// Ledger id for one candidate. A candidate is offered ONCE: re-prompting
    /// on every push (the service re-pushes as the count grows) would turn a
    /// helpful notice into nagging. The answer lives in the shared ledger
    /// rather than in a process-local set, so it also survives a tray restart
    /// and is visible to the main window.
    function _autoRuleNoticeId(candidateId) {
        return "auto-rule:" + String(candidateId || "")
    }
    /// Quiet only bridges the gap until the service drops an accepted candidate.
    readonly property int _autoRuleAcceptQuietMs: 600000

    /// Is a previous answer about this candidate still binding?
    function _autoRuleAnswered(candidateId) {
        if (Date.now() < Number(_autoRuleSnoozedIds[candidateId] || 0)) return true
        var at = noticeLedger.decidedAt(_autoRuleNoticeId(candidateId))
        return at > 0 && (Date.now() - at) < _autoRuleAcceptQuietMs
    }

    /// Put the addresses a closed notice was carrying to sleep, and drop the
    /// entries whose sleep is over so the map cannot grow with the session.
    function _snoozeCandidates(candidateIds) {
        var now = Date.now()
        var next = {}
        for (var known in _autoRuleSnoozedIds) {
            if (Number(_autoRuleSnoozedIds[known]) > now) {
                next[known] = _autoRuleSnoozedIds[known]
            }
        }
        for (var i = 0; i < (candidateIds || []).length; i += 1) {
            var id = String(candidateIds[i] || "")
            if (id !== "") next[id] = now + _autoRuleSnoozeMs
        }
        _autoRuleSnoozedIds = next
    }
    /// Most addresses one notice offers at a time. The service holds more; a
    /// list longer than this stops being a decision and becomes a chore, and
    /// what is left over rides along on the next notice.
    readonly property int _autoRuleMaxPerNotice: 10
    /// How long the addresses a closed notice was carrying stay quiet. Long
    /// enough not to feel like nagging, short enough that a browsing session
    /// still gets them offered again.
    readonly property int _autoRuleSnoozeMs: 1800000
    /// Candidate id -> epoch ms until which it stays quiet. Per candidate, not
    /// per category: closing one notice used to silence EVERY suggestion for
    /// half an hour, so a whole session's worth of new sites went unmentioned
    /// because of one window the user had waved away.
    property var _autoRuleSnoozedIds: ({})
    /// Explicit "quiet, please" from the menu. This one IS categorical — the
    /// user asked for silence, not for these particular addresses.
    property double _autoRuleSilencedUntilMs: 0
    /// Ids carried by the prompt currently on screen — the set every button
    /// acts on.
    property var _autoRuleActiveIds: []
    property int _autoRuleReviewSerial: -1
    // Only the initial review's unchecked rows carry implicit refusal consent.
    property var _autoRuleDeclineIds: []
    /// Ids awaiting the "turn on automatic mode?" confirmation — held apart
    /// from `_autoRuleActiveIds` so a cancel can leave the original notice's
    /// candidates untouched instead of discarding them.
    property var _autoRulesModePendingIds: []
    property var _autoRuleSiteById: ({})
    property bool _autoRuleFetchInFlight: false
    /// How many suggestions the main window's list shows by default, as the
    /// service counts them — the menu row's count.
    property int _autoRulePendingCount: 0
    /// An explicit review bypasses local pacing; the service owns refusals.
    property bool _autoRuleShowAll: false

    /// Re-open the offer on demand — the tray menu's way back to a notice that
    /// retired itself or was closed with "not now".
    function showAutoRuleSuggestions() {
        _autoRuleSilencedUntilMs = 0
        _autoRuleSnoozedIds = ({})
        _autoRuleShowAll = true
        _fetchAutoRuleCandidates()
    }

    function _onAutoRuleCandidatesChanged(event) {
        // Listed, not announced: the menu carries the count and opens the
        // prompt when the user asks for it.
        _autoRulePendingCount = Number(event["pending-count"] || 0)
        _autoRuleLatestAnchor = String(event["top-anchor"] || "")
        if (_autoRuleReviewOnScreen()) {
            _autoRuleOnlySitesNotOpening = true
            _refreshNoticeMutes(function() { tray._fetchAutoRuleCandidates() })
            return
        }
        // Except a site the user opened that does not open: that one gets its
        // card, also for what piled up while no surface of theirs was running.
        // The tray started for one card says nothing else.
        if (_noticeSite === "" && Pure.autoRuleNoticeDue(event)) {
            _autoRuleOnlySitesNotOpening = true
            // The mute is read afresh: it may have been set in the window.
            _refreshNoticeMutes(function() { tray._fetchAutoRuleCandidates() })
        }
    }

    /// The next prompt lists only sites that do not open over the main route.
    property bool _autoRuleOnlySitesNotOpening: false
    property string _autoRuleLatestAnchor: ""

    function _autoRuleReviewOnScreen() {
        return promptWindow && promptWindow.visible
            && promptWindow.presentationSerial === _autoRuleReviewSerial
            && _autoRuleActiveIds.length > 0
            && promptWindow.primaryAction
            && promptWindow.primaryAction.actionId === "auto-rules-accept"
    }

    function _fetchAutoRuleCandidates() {
        if (_autoRuleFetchInFlight) return
        var updatingReview = _autoRuleReviewOnScreen()
        var requestSerial = promptWindow ? promptWindow.presentationSerial : -1
        if (promptWindow && promptWindow.visible && !updatingReview) {
            if (_autoRuleLatestAnchor !== "")
                _reportDiscoveryForSite(_autoRuleLatestAnchor, "deferred", "client-busy")
            _presentOrQueue("auto-rules", function() { tray._fetchAutoRuleCandidates() })
            return
        }
        if (!bridgeAvailable || !rpc
                || typeof rpc.rpcAutoRuleCandidatesList !== "function") {
            console.log("tray auto-rules: no rpc bridge — cannot fetch candidates")
            return
        }
        var corr = rpc.rpcAutoRuleCandidatesList()
        if (!corr || corr === "") return
        _autoRuleFetchInFlight = true
        rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            tray._autoRuleFetchInFlight = false
            if ((promptWindow ? promptWindow.presentationSerial : -1) !== requestSerial
                    || (updatingReview && !tray._autoRuleReviewOnScreen())
                    || (!updatingReview && promptWindow && promptWindow.visible)) {
                tray._noticeQueue = Pure.noticeQueueWith(tray._noticeQueue,
                    {kind: "auto-rules", show: function() {tray._fetchAutoRuleCandidates()}},
                    tray._noticeQueueCap)
                tray._scheduleDrain()
                return
            }
            if (!ok || !payload) {
                console.warn("auto-rule candidates fetch failed:", code, msg)
                // A request left standing would turn a later unasked fetch into
                // a "nothing is waiting" window.
                tray._autoRuleShowAll = false
                tray._autoRuleOnlySitesNotOpening = false
                // The turn was spent without showing anything — let whatever is
                // behind it through rather than stalling the queue on a failure.
                tray._scheduleDrain()
                return
            }
            var list = payload.candidates || payload["candidates"] || []
            tray._autoRulePendingCount = Number(payload["pending-count"] || 0)
            tray._presentAutoRulePrompt(list)
        })
    }

    /// Sentence naming the route an answer would use. One line under the body
    /// beats repeating the route on every row — it is the same for all of them
    /// whenever the notice is about a single site.
    function _routeSentence(routeSlug) {
        if (routeSlug === "secondary") {
            return tr("tray.auto-rules.route-line-secondary",
                "They will go through the additional connection.")
        }
        if (routeSlug === "primary") {
            return tr("tray.auto-rules.route-line-primary",
                "They will go through the main connection.")
        }
        return ""
    }

    /// Is this offer one the host made about ITSELF? Such a row has no site
    /// it belongs to — printing the arrow anyway rendered as "this site
    /// needs itself", which is not a thing anyone can act on.
    ///
    /// The shared decision, with its structural backstop for a slug this
    /// build does not know.
    function _isSelfSigned(c) {
        return Pure.autoRuleIsSelfSigned(c)
    }

    /// Row subtitle: the site the address was seen with, plus the route when
    /// one notice mixes sites that do not share one.
    function _companionRowSubtitle(candidateAnchor, routeSlug, selfSigned) {
        var parts = []
        if (candidateAnchor !== "" && !selfSigned) {
            parts.push(tr("tray.auto-rules.item-companion-short", "← {name}")
                .replace("{name}", Pure.displayText(candidateAnchor)))
        }
        var route = _routeSentence(routeSlug)
        if (route !== "") parts.push(route)
        return parts.join(" · ")
    }

    /// The mark of an offer resting on less than the service adds on its own,
    /// and the basis it does rest on — the same words the suggestions page
    /// uses. Empty for an offer on full evidence.
    function _lessCertainMark(c) {
        if (String((c || {})["less-certain"] || "") === "") return ""
        return tr("rules.suggestions.inbox.less-certain", "less certain")
    }
    function _lessCertainLine(c) {
        var slug = String((c || {})["less-certain"] || "")
        if (slug === "") return ""
        var basis = tr("rules.suggestions.less-certain." + slug, "")
            .replace("{site}", Pure.displayText(String((c || {}).anchor || "")))
        return basis !== "" ? _lessCertainMark(c) + ": " + basis : _lessCertainMark(c)
    }

    /// "How do you know?" for one candidate, shown when the user asks for
    /// details. The user is being asked to change their own routing, so the
    /// evidence travels with the offer instead of being taken on trust.
    function _candidateDetailLine(c) {
        var parts = []
        var lessCertain = _lessCertainLine(c)
        if (lessCertain !== "") parts.push(lessCertain)
        var signal = String(c.signal || c["signal"] || "")
        if (signal !== "") {
            parts.push(tr("tray.auto-rules.signal." + signal, signal))
            var reach = Pure.siteOfferReach(signal, c["secondary-reach"])
            if (reach !== "") parts.push(tr("tray.auto-rules.reach." + reach, reach))
        }
        var observations = Number(c.observations || c["observations"] || 0)
        if (observations > 0) {
            parts.push(tr("tray.auto-rules.detail-observations",
                    "seen in {count} visits").replace("{count}", String(observations)))
        }
        var affinity = Number(c.affinity || c["affinity"] || 0)
        if (affinity > 0) {
            parts.push(tr("tray.auto-rules.detail-affinity",
                    "belongs to this site {percent}% of the time")
                .replace("{percent}", String(Math.round(affinity * 100))))
        }
        var kind = String(c["match-kind"] || c.matchKind || "")
        if (kind !== "") {
            parts.push(tr("tray.auto-rules.detail-match-kind." + kind, kind))
        }
        return parts.join(" \u00b7 ")
    }

    /// Normalise the wire rows, drop the ones already offered, and show the
    /// prompt. Nothing new to say -> nothing shown.
    function _presentAutoRulePrompt(candidates) {
        var updatingReview = _autoRuleReviewOnScreen()
        var existingIds = updatingReview ? _autoRuleActiveIds.slice() : []
        var ids = []
        var items = []
        var mutedIds = []
        var pacedIds = []
        var filteredIds = []
        var heldIds = []
        // Which route the answer would put them on. The user asked to see it
        // before deciding; it is the anchor's own route, so it is the same for
        // every row of one site and only differs when sites are mixed.
        var routes = []
        // Anchors of the rows actually SHOWN. The push event's `top-anchor` is
        // not usable for the heading: the list is fetched whole, so it routinely
        // contains companions of other sites — a notice headed
        // "docs.search.example" listed rows belonging to assistant.example and
        // reddit.com. The heading is derived from what the user can see.
        var anchorCounts = ({})
        // How many of the shown rows are offers a host made about itself.
        // When that is all of them the notice is about sites that do not
        // open, not about addresses some other site needs.
        // The rows shown, for the shared decision on what the notice is about.
        var shownRows = []
        // Group by site so rows of one site sit together; ties break on the
        // name, so the same set always lists in the same order.
        // Only what the inbox lists by default: a row the list hides is not
        // news, and offering it here made the popup disagree with the count.
        var ordered = Pure.autoRuleRowsShownByDefault(candidates).sort(function(a, b) {
            var ai = existingIds.indexOf(String((a || {}).id || ""))
            var bi = existingIds.indexOf(String((b || {}).id || ""))
            if (ai >= 0 || bi >= 0) {
                if (ai < 0) return 1
                if (bi < 0) return -1
                return ai - bi
            }
            var aa = String((a || {}).anchor || "")
            var bb = String((b || {}).anchor || "")
            if (aa === bb) return 0
            return aa < bb ? -1 : 1
        })
        // Asked by the user, the whole list; raised by the service, only the
        // sites that do not open.
        var onlySitesNotOpening = _autoRuleOnlySitesNotOpening && !_autoRuleShowAll
        _autoRuleOnlySitesNotOpening = false
        if (onlySitesNotOpening) {
            ordered = ordered.filter(function(r) {
                var id = String((r || {}).id || "")
                var alreadyShown = existingIds.indexOf(id) >= 0
                if (!alreadyShown && Pure.siteOfferReach(String((r || {}).signal || ""), r["secondary-reach"]) === "") return false
                if (!showNotifications || !notifySuggestionChanges
                        || tray._noticeMutedNow("site-not-opening")) {
                    mutedIds.push(id)
                    return false
                }
                if (!alreadyShown && !tray._siteNoticeDue(String((r || {})["proposed-match"] || ""), updatingReview)) {
                    pacedIds.push(id)
                    return false
                }
                return true
            })
        }
        for (var i = 0; i < ordered.length; i += 1) {
            var c = ordered[i] || {}
            var id = String(c.id || c["id"] || "")
            if (id === "") continue
            if (existingIds.indexOf(id) < 0 && !_autoRuleShowAll && _autoRuleAnswered(id)) {
                filteredIds.push(id)
                continue
            }
            if (ids.length >= _autoRuleMaxPerNotice) {
                heldIds.push(id)
                continue
            }
            var candidateAnchor = String(c.anchor || c["anchor"] || "")
            var selfSigned = _isSelfSigned(c)
            shownRows.push(c)
            // A host that signed its own offer is not a site whose
            // companions are being listed, so it must not become the
            // heading — that is what read as "this site needs itself".
            if (candidateAnchor !== "" && !selfSigned) {
                anchorCounts[candidateAnchor] = Number(anchorCounts[candidateAnchor] || 0) + 1
            }
            var candidateRoute = String(c.route || c["route"] || "")
            if (candidateRoute !== "" && routes.indexOf(candidateRoute) < 0) {
                routes.push(candidateRoute)
            }
            ids.push(id)
            // The window has no room for another answer: its details name the
            // `site.*` alternative, which the suggestions page offers.
            var anyZoneSite = String(c["any-zone-site"] || "")
            var anyZoneLine = anyZoneSite === "" ? ""
                : tr("rules.suggestions.inbox.any-zone",
                        "The same site in another zone: it can be added as {site}.* instead, every zone at once.")
                    .replace("{site}", anyZoneSite)
            items.push({
                key: id,
                primaryText: Pure.displayText(c["proposed-match"] || c.proposedMatch || ""),
                secondaryText: [_companionRowSubtitle(
                        candidateAnchor, routes.length > 1 ? candidateRoute : "", selfSigned),
                    _lessCertainMark(c)]
                    .filter(function(s) { return s !== "" }).join(" · "),
                detailText: [_candidateDetailLine(c), anyZoneLine]
                    .filter(function(s) { return s !== "" }).join("\n")
            })
        }
        _reportDiscovery(mutedIds, "hidden", "notifications-muted")
        _reportDiscovery(pacedIds, "deferred", "notification-pacing")
        if (pacedIds.length > 0) {
            if (!_siteNoticeRetryTimer.running) _siteNoticeRetryTimer.start()
        } else {
            _siteNoticeRetryTimer.stop()
        }
        _reportDiscovery(filteredIds, "hidden", "client-filter")
        _reportDiscovery(heldIds, "deferred", "client-busy")
        var anchorNames = Object.keys(anchorCounts)
        anchorNames.sort(function(a, b) {
            var d = anchorCounts[b] - anchorCounts[a]
            return d !== 0 ? d : (a < b ? -1 : (a > b ? 1 : 0))
        })
        var anchor = anchorNames.length > 0 ? anchorNames[0] : ""
        if (ids.length === 0) {
            if (updatingReview) {
                _autoRuleActiveIds = []
                _autoRuleDeclineIds = []
                _autoRuleSiteById = ({})
                _autoRuleReviewSerial = -1
                promptWindow.retire()
                _scheduleDrain()
                return
            }
            console.log("tray auto-rules: no eligible candidates; received", (candidates || []).length,
                "visible", ordered.length, "muted", mutedIds.length, "paced", pacedIds.length,
                "answered", filteredIds.length, "held", heldIds.length)
            // A click that produces no window reads as a broken menu item, so
            // an explicit request always gets an answer.
            if (_autoRuleShowAll) {
                _autoRuleShowAll = false
                _presentPrompt({
                    titleText: tr("tray.auto-rules.title", "Addresses a site needs"),
                    bodyText: tr("tray.auto-rules.none-pending",
                        "Nothing is waiting to be added right now."),
                    primaryAction: {
                        label: tr("action.close", "Close"),
                        actionId: "auto-rules-later",
                        accent: true
                    },
                    dismissActionId: "auto-rules-later",
                    autoRetireMs: _promptAutoRetireMs
                })
                return
            }
            _scheduleDrain()
            return
        }
        _autoRuleShowAll = false
        console.log("tray auto-rules: offering", ids.length, "addresses for", anchor)
        _autoRuleActiveIds = ids
        var sitesById = ({})
        shownRows.forEach(function(row) {
            if (Pure.siteOfferReach(String(row.signal || ""), row["secondary-reach"]) !== "")
                sitesById[String(row.id || "")] = String(row["proposed-match"] || "")
        })
        _autoRuleSiteById = sitesById
        _activeNoticeId = ""
        _siteHostsOnScreen = []

        var siteName = anchor !== ""
            ? Pure.displayText(anchor)
            : tr("tray.auto-rules.site-fallback", "a site you use")
        // The heading states only what is true of every row: a site that will
        // not open is not missing a companion, and a program out of reach of
        // site rules is not failing on the main route.
        var noticeKind = Pure.autoRuleNoticeKind(shownRows)
        var programNames = items.map(function(it) { return it.primaryText }).join(", ")
        var titleText = noticeKind === "http-path"
            ? tr("tray.auto-rules.title-http-path", "HTTPS answers differ between connections")
            : noticeKind === "shared-address"
            ? tr("tray.auto-rules.title-shared-address", "Checked names on a shared address")
            : noticeKind === "programs-own-resolver"
            ? tr("tray.auto-rules.title-app-own-resolver", "Programs your site rules do not reach")
            : noticeKind === "assorted"
            ? tr("tray.auto-rules.title-assorted", "Suggested rules")
            : noticeKind === "programs-blocked"
            ? tr("tray.auto-rules.title-app-blocked", "Programs the main connection will not carry")
            : noticeKind === "mixed-blocked"
            ? tr("tray.auto-rules.title-mixed-blocked", "Not getting through on the main connection")
            : noticeKind === "sites-blocked"
            ? tr("tray.auto-rules.title-blocked",
                    "Sites the main connection will not carry")
            : tr("tray.auto-rules.title", "Addresses a site needs")
        var bodyText
        if (noticeKind === "http-path") {
            bodyText = tr("tray.auto-rules.body-http-path",
                "An HTTPS request to these names failed on the main connection and answered on the additional connection. Review the names before adding a rule; this check does not verify the browser page.")
        } else if (noticeKind === "shared-address") {
            bodyText = tr("tray.auto-rules.body-shared-address",
                    "These DNS names passed the TLS check only over the additional connection. The shared address does not identify which site you opened. Review the names before adding a rule; page loading has not been verified.")
        } else if (noticeKind === "programs-own-resolver") {
            bodyText = tr("tray.auto-rules.body-app-own-resolver",
                    "{name} looks up site names on its own, so rules by site name do not apply to it. A rule for the program sends all of its connections over the additional connection.")
                .replace("{name}", programNames)
        } else if (noticeKind === "assorted") {
            bodyText = tr("tray.auto-rules.body-assorted",
                    "Each item below says why it is offered.")
        } else if (noticeKind === "programs-blocked") {
            bodyText = tr("tray.auto-rules.body-app-blocked",
                    "Most connections of {name} fail on the main connection.")
                .replace("{name}", programNames)
        } else if (noticeKind === "mixed-blocked") {
            bodyText = tr("tray.auto-rules.body-mixed-blocked",
                    "The programs and sites below keep failing on the main connection.")
        } else if (noticeKind === "sites-blocked") {
            var oneReach = Pure.siteOfferReach(shownRows[0].signal, shownRows[0]["secondary-reach"])
            bodyText = ids.length > 1
                ? tr("tray.auto-rules.body-blocked-multi",
                        "Connections to {count} sites keep failing on the main connection.")
                    .replace("{count}", String(ids.length))
                // One site: the same words as its card, as sure as the probe
                // of the additional route made them.
                : (oneReach === "confirmed" || oneReach === "unconfirmed"
                    ? _siteNoticeBody(String(shownRows[0]["proposed-match"] || ""), oneReach)
                    : tr("tray.auto-rules.body-blocked",
                        "Connections to {name} keep failing on the main connection.")
                        .replace("{name}", items[0].primaryText))
        } else {
            // One heading cannot honestly name one site when the rows belong
            // to several; each row still says which site it came from.
            bodyText = anchorNames.length > 1
                ? tr("tray.auto-rules.body-multi",
                        "Found addresses that {count} of the sites you routed need.")
                    .replace("{count}", String(anchorNames.length))
                : tr("tray.auto-rules.body",
                        "Found addresses without which {name} will not work fully.")
                    .replace("{name}", siteName)
        }
        // Mixed routes are named per row instead; one shared route reads
        // better as a sentence than as a repeated tag.
        if (routes.length === 1) {
            var routeLine = _routeSentence(routes[0])
            if (routeLine !== "") bodyText = bodyText + "\n" + routeLine
        }
        bodyText = bodyText + "\n" + tr("tray.auto-rules.unchecked-declined",
            "Unchecked rows will be declined; you can bring them back later in the app.")
        if (updatingReview) {
            bodyText += "\n" + tr("tray.auto-rules.new-rows-pending",
                "Newly arrived rows stay pending unless you select them.")
        }
        var config = {
            titleText: titleText,
            bodyText: bodyText,
            items: items,
            selectable: true,
            emptyText: tr("tray.auto-rules.empty",
                "No addresses to suggest right now."),
            listAccessibleName: tr("tray.auto-rules.list-accessible-name",
                "Suggested addresses"),
            primaryAction: {
                label: tr("tray.auto-rules.action.accept", "Add checked"),
                actionId: "auto-rules-accept",
                accent: true
            },
            secondaryAction: {
                label: tr("tray.auto-rules.action.always",
                    "Add automatically from now on"),
                actionId: "auto-rules-always",
                // Turning on unattended writes gets its own yes/no first —
                // the click swaps this window to a confirm screen instead of
                // closing it and acting immediately.
                keepsOpen: true
            },
            tertiaryAction: {
                label: tr("action.details", "Details"),
                actionId: "auto-rules-details",
                keepsOpen: true
            },
            dismissAction: {
                label: tr("tray.auto-rules.action.dismiss",
                    "Never suggest checked"),
                actionId: "auto-rules-dismiss"
            },
            // Closing the window is "not now", NOT the refusal the button
            // means: the two used to share one id, so the close box silently
            // buried the addresses for good.
            dismissActionId: "auto-rules-later",
            autoRetireMs: _promptAutoRetireMs
        }
        var presented
        if (updatingReview) {
            promptWindow.replaceContent(config)
            presented = _autoRuleReviewOnScreen()
        } else {
            presented = _presentPrompt(config)
            if (presented) {
                _autoRuleReviewSerial = promptWindow.presentationSerial
                _autoRuleDeclineIds = ids.slice()
            }
        }
        if (presented) {
            var newlyShown = shownRows.filter(function(row) {
                return existingIds.indexOf(String(row.id || "")) < 0
            })
            if (onlySitesNotOpening && newlyShown.length > 0) {
                _recordSitesShown(newlyShown.map(function(r) {
                    return String((r || {})["proposed-match"] || "")
                }))
            }
            _reportDiscovery(newlyShown.map(function(row) {return String(row.id || "")}), "delivered", "shown")
        } else {
            _reportDiscovery(ids, "deferred", "client-busy")
            _autoRuleActiveIds = []
            _autoRuleDeclineIds = []
            _autoRuleReviewSerial = -1
            _scheduleDrain()
        }
    }

    // ── External address of the additional route ─────────────────────────────
    //
    // The additional link's own client often cannot say which address the
    // outside world sees behind it. The service can, and pushes it once the
    // link has settled after connecting; the menu shows it.

    /// How long a notice that asks NOTHING stays on screen — "routing is
    /// back" and the like. Long enough to read, short enough that a user who walked away comes back to their own work
    /// rather than to a stale window sitting over it. Notices that carry a
    /// decision keep `_promptAutoRetireMs`: those wait for an answer.
    readonly property int _infoNoticeMs: 10000

    function _onSecondaryExternalAddress(event) {
        var observed = String(event["external-address"] || "")
        if (observed === "") return
        _externalSecondary = observed
        _externalSecondaryCachedAtMs = 0
        _secondaryExternalWithdrawn = false
        // A reconnect inside the service's quiet period refreshes the menu only.
        if (event.quiet === true) return
        var line = tr("tray.external-address.body",
                "External address of the additional connection: {address}")
            .replace("{address}", observed)
        var adapter = String(event["adapter-name"] || "")
        // One event, one notice: the "routing is working again" notice still
        // on screen carries the address instead of a second window over it.
        // That notice was offered moments ago, so the mute list is fresh.
        if (_restoredNoticeOnScreen() && !_noticeMutedNow("external-address")) {
            var cfg = Object.assign({}, _restoredNoticeConfig)
            cfg.bodyText = String(cfg.bodyText || "") + "\n" + line
            // The offer to check each time has just been answered by the check.
            cfg.tertiaryAction = null
            promptWindow.replaceContent(cfg)
            return
        }
        if (!showNotifications) return
        // Raised with the window open too: its card waits in a list, while the
        // user who has just connected is looking for the address now.
        var body = adapter === "" ? line : line + "\n" + tr("tray.external-address.adapter",
            "Adapter: {name}").replace("{name}", Pure.displayText(adapter))
        _offerNotice("external-address", "external-address", function() {
            tray._presentPrompt({
                titleText: tray.tr("tray.external-address.title", "Additional connection is up"),
                bodyText: body,
                secondaryAction: tray._noticeMuteAction("external-address"),
                dismissActionId: "external-address-dismiss",
                autoRetireMs: tray._infoNoticeMs
            })
        })
    }

    /// The "routing is working again" notice on screen, for the address that
    /// follows it to join; -1 when none was shown.
    property int _restoredNoticeSerial: -1
    property var _restoredNoticeConfig: null
    function _restoredNoticeOnScreen() {
        return _restoredNoticeConfig !== null && !!promptWindow && promptWindow.visible
            && promptWindow.presentationSerial === _restoredNoticeSerial
    }

    /// The user's automatic-check setting, as last read; null unread. The
    /// offer to switch it on shows only once it reads off.
    property var _externalAutoCheck: null

    /// "Check it each time" from the notice: the full policy write with only
    /// the opt-in changed. Switching it on while connected counts as a
    /// connection, so the service answers with the address shortly.
    function _turnOnExternalAddressCheck() {
        if (!bridgeAvailable || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function"
                || typeof nrrNativeBridge.rpcRoutePolicyUpdate !== "function") return
        var readCorr = nrrNativeBridge.rpcSnapshotInitialGet()
        if (!readCorr) return
        rpc.registerRpcCallback(readCorr, function(ok, snapshot, code, msg) {
            if (!ok) {
                console.warn("tray external-address opt-in: policy read failed:", code, msg)
                return
            }
            var cur = (snapshot && (snapshot["route-policy"] || snapshot.routePolicy)) || {}
            var req = tray._buildFullRoutePolicyReq(cur)
            req["external-address-auto-check"] = true
            req["apply-only"] = ["external-address-auto-check"]
            var writeCorr = nrrNativeBridge.rpcRoutePolicyUpdate(req)
            if (!writeCorr) return
            tray.rpc.registerRpcCallback(writeCorr, function(ok2, p2, code2, msg2) {
                if (!ok2) {
                    console.warn("tray external-address opt-in: write failed:", code2, msg2)
                    return
                }
                tray._externalAutoCheck = true
                tray._recordIntent({ "namespace": "route-policy",
                                     "merge": { "external-address-auto-check": true } })
            })
        })
    }

    // ── "Is this your VPN?" when the additional link comes up ────────────────
    //
    // With no VPN client set, the running programs tied by name to the bound
    // additional adapter are offered — never confirmed silently, since a wrong
    // guess would let a program past leak protection. The window shows the
    // same offer as a card; the shared ledger id makes one answer do for both.

    /// Confirmed link providers as last read; -1 unread.
    property int _linkProviderCount: -1
    /// The bound additional adapter's stored name; "" when none is bound.
    property string _secondaryBindingName: ""
    property var _vpnClientOfferAsked: ({})
    property var _vpnClientOffer: null

    function _readLinkPolicy(policy) {
        var apps = (policy || {})["secondary-link-provider-apps"]
        if (Array.isArray(apps)) _linkProviderCount = apps.length
        var secondary = (policy || {}).secondary || null
        _secondaryBindingName = secondary ? String(secondary["display-name"] || "") : ""
        var auto = Pure.routePolicyEffective(policy || {}, "external-address-auto-check")
        if (auto === true || auto === false) _externalAutoCheck = auto
    }

    property bool _vpnClientOfferChecking: false
    /// Read the policy afresh (the set may have been filled in the window),
    /// then decide.
    function _maybeOfferVpnClient() {
        if (_vpnClientOfferChecking || !showNotifications || _windowOnScreen()) return
        if (!bridgeAvailable || typeof nrrNativeBridge === "undefined" || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function") return
        var corr = nrrNativeBridge.rpcSnapshotInitialGet()
        if (!corr) return
        _vpnClientOfferChecking = true
        rpc.registerRpcCallback(corr, function(ok, payload) {
            tray._vpnClientOfferChecking = false
            if (!ok || !payload) return
            tray._readLinkPolicy(payload["route-policy"] || {})
            tray._offerVpnClientIfDue()
        })
    }

    function _offerVpnClientIfDue() {
        if (_linkProviderCount !== 0 || _secondaryBindingName === "") return
        if (_enforcementDownRoles.indexOf("secondary") >= 0) return
        var id = Pure.vpnClientOfferNoticeId(_secondaryBindingName)
        if (_vpnClientOfferAsked[id] || noticeLedger.isDecided(id)) return
        if (!rpc || typeof rpc.rpcVpnDiscover !== "function") return
        var asked = Object.assign({}, _vpnClientOfferAsked)
        asked[id] = true
        _vpnClientOfferAsked = asked
        var link = _secondaryBindingName
        var corr = rpc.rpcVpnDiscover()
        if (!corr) return
        rpc.registerRpcCallback(corr, function(ok, payload) {
            if (!ok || !payload) return
            var rows = Pure.vpnPickerRows(Pure.vpnDiscoveredRows(payload.candidates || []), [])
            var offer = Pure.vpnPickerLinkOffer(rows, link)
            if (offer.exePaths.length === 0) return
            tray._presentOrQueue("vpn-client-offer", function() {
                tray._vpnClientOffer = { id: id, rows: rows, exePaths: offer.exePaths }
                var names = Pure.displayTextList(offer.exePaths.map(function(p) {
                    return Pure.vpnProviderNames([{ "exe-path": p, "display-name": "" }])[0]
                }))
                tray._presentPrompt({
                    titleText: tray.tr("notifications.vpn-client-trust.title", "Is this your VPN?"),
                    bodyText: tray.tr("notifications.vpn-client-offer.body",
                            "Looks like your VPN is {name}. Use it as your VPN client, so it keeps working over your main connection while leak protection is on? Programs: {apps}")
                        .replace("{name}", Pure.displayText(offer.name))
                        .replace("{apps}", names.join(", ")),
                    primaryAction: {
                        label: tray.tr("notifications.vpn-client-offer.use", "Use it"),
                        actionId: "vpn-client-offer-use",
                        accent: true
                    },
                    secondaryAction: {
                        label: tray.tr("notifications.vpn-client-offer.choose", "Choose…"),
                        actionId: "vpn-client-offer-choose"
                    },
                    dismissAction: {
                        label: tray.tr("action.not-now", "Not now"),
                        actionId: "vpn-client-offer-later"
                    },
                    dismissActionId: "vpn-client-offer-close",
                    autoRetireMs: tray._promptAutoRetireMs
                })
            })
        })
    }

    /// "Use it": the offered programs added over a fresh read of the set,
    /// the same result the window's picker writes.
    function _useVpnClientOffer(offer) {
        if (!offer || !bridgeAvailable || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function"
                || typeof rpc.rpcRouteLinkProviderSet !== "function") return
        var readCorr = nrrNativeBridge.rpcSnapshotInitialGet()
        if (!readCorr) return
        rpc.registerRpcCallback(readCorr, function(ok, snapshot) {
            if (!ok) return
            var cur = (snapshot && (snapshot["route-policy"] || snapshot.routePolicy)) || {}
            var existing = cur["secondary-link-provider-apps"] || []
            var apps = Pure.vpnPickerResultApps(offer.rows, offer.exePaths, existing)
            var writeCorr = tray.rpc.rpcRouteLinkProviderSet(
                { "role": "secondary", "link-provider-apps": apps })
            if (!writeCorr) return
            tray.rpc.registerRpcCallback(writeCorr, function(ok2, p2, code2, msg2) {
                if (!ok2) {
                    console.warn("tray vpn-client offer: write failed:", code2, msg2)
                    return
                }
                tray._linkProviderCount = ((p2 && p2["link-provider-apps"]) || apps).length
            })
        })
    }

    /// The additional link went down or changed: the exit it had is not its
    /// exit now. Only a fresh answer — the service's push after it reconnects,
    /// or a check the user asks for — shows one again; neither a remembered
    /// row nor the "last known" cache may stand in for it meanwhile.
    property bool _secondaryExternalWithdrawn: false
    function _withdrawSecondaryExternal() {
        _externalSecondary = ""
        _externalSecondaryCachedAtMs = 0
        _secondaryExternalWithdrawn = true
    }

    // ── `?` rules that work only on the other route ──────────────────────────
    //
    // The service holds the list; the window shows the same question as a card.
    // An answer on either surface empties the list, and the push that says so
    // takes this notice down.
    property var verifyVerdicts: VerifyVerdicts {
        rpc: tray.rpc
        onNoticeChanged: tray._onVerifyVerdictsChanged()
    }
    /// Ids the last notice carried: a refresh that brings nothing new does not
    /// raise it again.
    property var _verifyVerdictShownIds: []
    property bool _verifyVerdictOnScreen: false
    /// The ids the window on screen counts: the answer covers these only.
    property var _verifyVerdictOnScreenIds: []

    function _onVerifyVerdictsChanged() {
        var notice = verifyVerdicts.notice
        if (!notice) {
            _verifyVerdictShownIds = []
            if (_verifyVerdictOnScreen && promptWindow && promptWindow.visible) promptWindow.retire()
            _verifyVerdictOnScreen = false
            return
        }
        if (!showNotifications) return
        var fresh = false
        for (var i = 0; i < notice.ids.length; i += 1) {
            if (_verifyVerdictShownIds.indexOf(notice.ids[i]) < 0) { fresh = true; break }
        }
        if (!fresh) return
        _verifyVerdictShownIds = notice.ids.slice()
        _presentOrQueue("verify-verdicts", function() { tray._showVerifyVerdicts() })
    }

    function _showVerifyVerdicts() {
        var notice = verifyVerdicts.notice
        if (!notice) {
            _scheduleDrain()
            return
        }
        var items = []
        for (var i = 0; i < notice.shown.length; i += 1) {
            items.push({
                primaryText: notice.shown[i].value,
                secondaryText: routeLabel(notice.shown[i].to === "secondary" ? "secondary" : "primary")
            })
        }
        var body = tr("notifications.verify-verdicts.body",
            "They do get through over the other connection and use it until the service restarts. “Move” writes them there for good; “Not now” keeps them as written and checks again after the service restarts.")
        if (notice.more > 0) {
            body += "\n" + tr("notifications.block-notice.backlog.more", "and {count} more")
                .replace("{count}", String(notice.more))
        }
        _verifyVerdictOnScreen = true
        _verifyVerdictOnScreenIds = notice.ids.slice()
        _presentPrompt({
            titleText: tr("notifications.verify-verdicts.title",
                    "Addresses that do not open where they are written: {count}")
                .replace("{count}", String(notice.ids.length)),
            bodyText: body,
            items: items,
            listAccessibleName: tr("notifications.verify-verdicts.list",
                "Rules and the connection they would move to"),
            primaryAction: {
                label: tr("action.move", "Move"),
                actionId: "verify-verdicts-move",
                accent: true
            },
            secondaryAction: {
                label: tr("action.not-now", "Not now"),
                actionId: "verify-verdicts-later"
            },
            // Closing the window answers nothing: the card in the main window
            // still asks.
            dismissActionId: "verify-verdicts-close",
            autoRetireMs: _promptAutoRetireMs
        })
    }

    /// "Move" from the tray. With a rule-set folder the move is made here and
    /// the bound files follow it; without one the folder has to be chosen
    /// first, and that happens in the main window, where the same card waits.
    function _moveVerifyVerdicts(shownIds) {
        var presence = guiPresence ? guiPresence.read() : { rulesFolder: "" }
        if (String(presence.rulesFolder || "") === "") {
            if (typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                    && typeof nrrNativeBridge.openMainGuiFocused === "function") {
                nrrNativeBridge.openMainGuiFocused("rules", "", "")
            } else {
                triggerAction("rules")
            }
            return
        }
        verifyVerdicts.accept(function(ok, code) {
            if (!ok) console.log("tray verify-verdicts: accept failed:", code)
        }, shownIds)
    }

    // ── Rules in the files vs rules being enforced ───────────────────────────
    //
    // The main window compares the two continuously and raises its amber
    // banner. With the window closed — or simply behind other work — nobody
    // sees that banner, so the tray runs the same comparison (see
    // `RulesDriftWatch`) and asks here.

    /// Ledger id of the divergence currently offered, "" when none is.
    property string _rulesDriftNoticeId: ""
    /// How long an answered divergence stays quiet while it is still there.
    /// Answering means "not now", not "never" — a rule set that has been out of
    /// sync for a working day is worth mentioning once more.
    readonly property int _rulesDriftRefractoryMs: 6 * 60 * 60 * 1000

    /// How long after an applied mutation the divergence question stays down.
    /// Long enough for the window's persist pass (or this tray's) to reach the
    /// disk, short enough that a divergence which really did survive is still
    /// raised in the same sitting.
    readonly property int _rulesDriftPostMutationQuietMs: 45000
    property double _rulesDriftQuietUntilMs: 0

    /// How stale the mute list may get while the drift watch re-asks every
    /// tick: it is read from cache here, so a lifted mute shows within this.
    readonly property int _noticeMutesMaxAgeMs: 10 * 60 * 1000

    function _onRulesDriftDetected(details) {
        if (!showNotifications) return
        var noticeId = String((details || {}).signature || "")
        if (noticeId === "") return
        if (Date.now() - _noticeMutesReadAtMs > _noticeMutesMaxAgeMs) _refreshNoticeMutes(null)
        if (_noticeMutedNow("rules-drift")) {
            // Unlatched, so the divergence is offered again once the mute lapses.
            rulesDriftWatch.resetReported()
            return
        }
        if (Date.now() < _rulesDriftQuietUntilMs) {
            console.log("tray rules-drift: held back — a write is still settling")
            rulesDriftWatch.resetReported()
            return
        }
        var decidedAt = noticeLedger.decidedAt(noticeId)
        if (decidedAt > 0 && (Date.now() - decidedAt) < _rulesDriftRefractoryMs) {
            // Still suppressed. Clear the watch's latch so the same divergence
            // is re-offered once the refractory window is over, without needing
            // its own timer.
            rulesDriftWatch.resetReported()
            return
        }
        // Never displace a question already waiting for an answer.
        if (promptWindow && promptWindow.visible) {
            rulesDriftWatch.resetReported()
            return
        }

        var routes = (details || {}).routes || []
        var items = []
        for (var i = 0; i < routes.length; i += 1) {
            var r = routes[i] || {}
            items.push({
                primaryText: routeLabel(String(r.route) === "secondary" ? "secondary" : "primary"),
                secondaryText: String(r.path || "")
            })
        }
        _rulesDriftNoticeId = noticeId
        _activeNoticeId = noticeId
        _presentPrompt({
            titleText: tr("tray.rules-drift.title",
                "Your rule files differ from what is applied"),
            bodyText: tr("tray.rules-drift.body",
                "The rules in your files are not the ones in use right now. Apply them, or open the program to see the difference."),
            items: items,
            listAccessibleName: tr("tray.rules-drift.list-accessible-name",
                "Rule files that differ"),
            // Looking first, acting second: "Apply" here takes the FILE side
            // and would silently drop an edit the user has open in the window.
            // The accented answer is therefore the one that shows the
            // difference; applying stays available, one button over.
            primaryAction: {
                label: tr("tray.rules-drift.action.compare", "Open and compare"),
                actionId: "rules-drift-open",
                accent: true
            },
            secondaryAction: {
                label: tr("tray.rules-drift.action.apply-files", "Apply the files"),
                actionId: "rules-drift-apply"
            },
            tertiaryAction: _noticeMuteAction("rules-drift"),
            dismissAction: {
                label: tr("action.dismiss", "Dismiss"),
                actionId: "rules-drift-dismiss"
            },
            autoRetireMs: _promptAutoRetireMs
        })
    }

    /// The divergence resolved on its own (the user applied the files from the
    /// window, or edited them back). Take the question down — it no longer has
    /// an answer worth giving.
    function _onRulesDriftCleared() {
        if (_rulesDriftNoticeId === "") return
        if (promptWindow && promptWindow.visible
                && _activeNoticeId === _rulesDriftNoticeId) {
            promptWindow.retire()
            _activeNoticeId = ""
        }
        _rulesDriftNoticeId = ""
    }

    // ── Blocked connection notices ────────────────────────────────────────────
    //
    // The service raises one notice per block EPISODE — not per retried packet
    // — and already filters against the mutes this tray writes: once a mute
    // covers a destination, app or "all", the matching pushes simply stop
    // arriving. There is no client-side ledger to keep in step with the main
    // window because the main window does not show this notice at all.

    /// Destination of a ONE-block notice — the sub-screens (route confirm,
    /// snooze choice) name it. Empty while the notice lists several blocks;
    /// `_blockNoticeShown` is then what they read.
    property string _blockNoticeDestination: ""
    /// Reason slug every block on screen shares, "" when they differ — the
    /// mute chooser offers to silence this whole class.
    property string _blockNoticeReason: ""

    /// Blocks that have arrived and not been shown yet.
    ///
    /// Two failures made one window per block the wrong shape. A page that
    /// cannot reach five hosts produced five windows, each waiting for its own
    /// answer; and the queue keeps only the NEWEST entry of a kind, so the
    /// second of three was dropped without ever being seen. Collecting for a
    /// moment and presenting once fixes both: nothing is lost, and a burst
    /// costs one decision.
    property var _blockNoticeBatch: []
    /// The blocks the notice on screen is about. Snooze and mute act on all of
    /// them — "stop telling me about this" is rarely meant for one address out
    /// of five — while the route action acts on the checked rows only.
    property var _blockNoticeShown: []
    /// The rows as drawn, in list order: row index -> the blocks behind it.
    property var _blockNoticeRows: []
    /// `promptWindow.presentationSerial` of the block list, -1 when none is
    /// up. A sub-screen (route confirm, snooze, mute) is a new presentation, so
    /// a block arriving then waits its turn instead of swapping the chooser
    /// out from under the user.
    property int _blockNoticeListSerial: -1
    /// What the route action was pressed for, captured WITH the checkboxes at
    /// that moment: the confirm screen replaces the list, and the answer has to
    /// still be about what was checked when it was asked for.
    property var _blockNoticeRouteTargets: []
    /// Long enough for a page's burst of requests to land in one notice, short
    /// enough that the notice still reads as a reaction to what just happened.
    readonly property int _blockNoticeCollectMs: 3000
    /// Rows a merged notice lists before it falls back to "and N more". The
    /// rest are still covered by snooze and mute, which act on the whole batch.
    readonly property int _blockNoticeListCap: 5
    /// Bound on the batch itself: past this the machine is having an outage,
    /// not a moment, and the oldest rows are the least useful to show.
    readonly property int _blockNoticeBatchCap: 50
    property Timer _blockNoticeCollectTimer: Timer {
        interval: tray._blockNoticeCollectMs
        repeat: false
        onTriggered: tray._presentBlockNoticeBatch()
    }

    /// Reasons whose rows fold per program. Routing answers none of them — a
    /// switch does, or the route is already down — so the addresses are
    /// detail, and five rows of one program's DNS servers were noise. Routeable
    /// reasons keep a row per address: a group tick would route every site a
    /// browser failed on when the user meant one of them.
    readonly property var _blockNoticeGroupableReasons:
        ["dns-lockdown", "ipv6-blocked", "route-unavailable"]

    /// Local cooldowns survive service reconnects for this tray session.
    property var _blockNoticeQuietUntil: ({})
    /// A dismissed notice means "I have seen this"; the same program failing
    /// the same way a minute later is the same news.
    readonly property int _blockNoticeQuietMs: 60 * 60 * 1000

    function _onBlockNoticeRaised(event) {
        if (!showNotifications || !notifyBlockNotices) {
            console.log("tray block-notice: suppressed — notifications are off")
            return
        }
        var destination = String(event.destination || "")
        if (destination === "") {
            console.log("tray block-notice: suppressed — frame carries no destination")
            return
        }
        // Same signal RulesDriftWatch gates on: the main window is in front of
        // the user and a toast in the corner would only get in its way.
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) {
            console.log("tray block-notice: suppressed — main window is active")
            return
        }
        var entry = {
            destination: destination,
            app: String(event.app || ""),
            reason: String(event.reason || ""),
            attempts: Number(event.attempts || 0),
            launchedBy: _launchedByChain(event["launched-by"])
        }
        if (_blockNoticeQuiet(entry)) {
            console.log("tray block-notice: suppressed — dismissed within the hour:",
                entry.app !== "" ? entry.app : destination, entry.reason)
            return
        }
        if (_rememberBlockNotice(entry)) return
        console.log("tray block-notice: collecting notice for", destination)
        // The timer is NOT restarted by later arrivals: a steady stream would
        // otherwise push the notice away for as long as it lasts, which is
        // exactly when the user wants to hear about it.
        if (!_blockNoticeCollectTimer.running) _blockNoticeCollectTimer.start()
    }

    /// Where a block goes: into the list already on screen, or into the batch
    /// for the next window. True when it joined the window.
    function _rememberBlockNotice(entry) {
        if (!_blockNoticeListOnScreen()) {
            _blockNoticeBatch = _foldBlockNotice(_blockNoticeBatch, entry)
            return false
        }
        console.log("tray block-notice: joining the notice on screen:", entry.destination)
        var before = _blockNoticeShown
        var keepRetireDeadline = entry.reason === "dns-lockdown" && before.some(function(shown) {
            return _blockNoticeQuietKey(shown) === _blockNoticeQuietKey(entry)
        })
        _blockNoticeShown = _foldBlockNotice(before, entry)
        // A one-block notice had no checkboxes: its block was what the button
        // meant, so it stays chosen once the window turns into a list.
        var carried = before.length === 1
            ? [Pure.groupBlockNotices(before, _blockNoticeGroupableReasons)[0].key] : []
        _renderBlockNotice(true, carried, keepRetireDeadline)
        return true
    }

    /// Fold one block into `list`: a repeat of a block already there updates
    /// its row, anything else is appended. The service folds retries of one
    /// episode already; this catches the second episode inside one notice.
    function _foldBlockNotice(list, entry) {
        var out = list.slice()
        for (var i = 0; i < out.length; i += 1) {
            if (out[i].destination === entry.destination
                    && out[i].app === entry.app
                    && out[i].reason === entry.reason) {
                out[i] = {
                    destination: entry.destination,
                    app: entry.app,
                    reason: entry.reason,
                    attempts: entry.reason === "dns-lockdown"
                        ? Number(out[i].attempts || 0) + entry.attempts
                        : Math.max(Number(out[i].attempts || 0), entry.attempts),
                    // The latest episode's parents: a second one may come from
                    // another shell, and what the user sees should be current.
                    launchedBy: entry.launchedBy.length > 0
                        ? entry.launchedBy : (out[i].launchedBy || [])
                }
                return out
            }
        }
        out.push(entry)
        while (out.length > _blockNoticeBatchCap) out.shift()
        return out
    }

    /// Is the block list itself on screen and still waiting for an answer?
    /// A pressed button settles the window a pass before it goes down; a block
    /// arriving in that gap belongs to the next window, not to this one.
    function _blockNoticeListOnScreen() {
        return !!promptWindow && promptWindow.visible && !promptWindow._settled
            && _blockNoticeListIsCurrent()
    }
    function _blockNoticeListIsCurrent() {
        return !!promptWindow && _blockNoticeListSerial >= 0
            && promptWindow.presentationSerial === _blockNoticeListSerial
            && _blockNoticeShown.length > 0
    }

    /// Hand the batch to the surface. Presenting goes through the same queue as
    /// every other notice, and the closure reads the batch when it RUNS — so
    /// blocks that arrive while another notice is still up join the same
    /// window instead of queueing behind it.
    function _presentBlockNoticeBatch() {
        if (_blockNoticeBatch.length === 0) return
        if (_blockNoticeListOnScreen()) {
            var waiting = _blockNoticeBatch
            _blockNoticeBatch = []
            for (var i = 0; i < waiting.length; i += 1) _rememberBlockNotice(waiting[i])
            return
        }
        _presentOrQueue("block-notice", function() {
            tray._showBlockNoticeBatch()
        })
    }

    /// Present what has collected: one block reads as a sentence, several
    /// become one list.
    function _showBlockNoticeBatch() {
        // A block collected while its twin's notice was still being closed
        // must not bring that notice straight back.
        var batch = _blockNoticeBatch.filter(function(e) { return !tray._blockNoticeQuiet(e) })
        _blockNoticeBatch = []
        // Nothing left to show still frees the queue for the next notice.
        if (batch.length === 0) { _scheduleDrain(); return }
        _blockNoticeShown = batch
        _renderBlockNotice(false, [])
    }

    /// Draw `_blockNoticeShown`: freshly, or over the list already on screen.
    /// In place, the window keeps its ticks and is never re-shown — closing
    /// and reopening it inside one pass is the Qt assert the drain timer
    /// exists to avoid.
    function _renderBlockNotice(inPlace, carriedKeys, keepRetireDeadline) {
        var shown = _blockNoticeShown
        var config = shown.length === 1
            ? _singleBlockNoticeConfig(shown[0])
            : _mergedBlockNoticeConfig(shown, inPlace && promptWindow.detailsExpanded)
        _activeNoticeId = ""
        if (inPlace) {
            config.preCheckedKeys = carriedKeys || []
            promptWindow.replaceContent(config, keepRetireDeadline)
        } else {
            _presentPrompt(config)
        }
        _blockNoticeListSerial = promptWindow.presentationSerial
    }

    /// Blocks that arrived while a notice was being answered get their turn as
    /// soon as it is over, without waiting for the next one to push the timer.
    function _scheduleBlockNoticeBatch() {
        if (_blockNoticeBatch.length === 0) return
        if (!_blockNoticeCollectTimer.running) _blockNoticeCollectTimer.start()
    }

    /// The notice is over, whichever way it ended. Frees the surface and lets
    /// anything that collected meanwhile take its turn.
    function _blockNoticeAnswered() {
        _blockNoticeShown = []
        _blockNoticeRows = []
        _blockNoticeListSerial = -1
        _scheduleDrain()
        _scheduleBlockNoticeBatch()
    }

    // ── Quiet period ──

    function _blockNoticeQuietKey(entry) {
        var app = String(entry.app || "").toLowerCase()
        // Without a program the pair would silence every unattributed block of
        // that reason; the address is the narrowest thing left to key on.
        return (app !== "" ? "app|" + app : "dest|" + String(entry.destination || ""))
            + "|" + String(entry.reason || "")
    }

    function _blockNoticeQuiet(entry) {
        return Date.now() < Number(_blockNoticeQuietUntil[_blockNoticeQuietKey(entry)] || 0)
    }

    /// Defer repeats of a dismissed notice or an auto-retired DNS notice.
    function _quietShownBlockNotices(onlyReason) {
        var now = Date.now()
        var next = {}
        for (var known in _blockNoticeQuietUntil) {
            if (Number(_blockNoticeQuietUntil[known]) > now) {
                next[known] = _blockNoticeQuietUntil[known]
            }
        }
        var tracked = Object.keys(next).length
        for (var i = 0; i < _blockNoticeShown.length; i += 1) {
            var entry = _blockNoticeShown[i]
            if (onlyReason && entry.reason !== onlyReason) continue
            var key = _blockNoticeQuietKey(entry)
            if (next[key] === undefined) {
                if (onlyReason && tracked >= 256) break
                tracked += 1
            }
            next[key] = now + _blockNoticeQuietMs
        }
        _blockNoticeQuietUntil = next
    }

    // ── Who started the program ──

    /// `launched-by` of a block: image names, nearest parent first. Read
    /// defensively — an older service sends nothing, and a garbled value must
    /// cost a missing line, not the notice.
    function _launchedByChain(raw) {
        var list = typeof raw === "string" ? [raw]
            : (raw && typeof raw.length === "number" ? raw : [])
        var out = []
        for (var i = 0; i < list.length && out.length < 6; i += 1) {
            var name = (list[i] === undefined || list[i] === null) ? "" : Pure.displayText(String(list[i]).trim())
            if (name !== "") out.push(name.length > 64 ? name.slice(0, 63) + "…" : name)
        }
        return out
    }

    /// The most recent non-empty chain among `entries`.
    function _blockNoticeChainOf(entries) {
        for (var i = entries.length - 1; i >= 0; i -= 1) {
            var chain = entries[i].launchedBy || []
            if (chain.length > 0) return chain
        }
        return []
    }

    /// "curl.exe ← powershell.exe ← WindowsTerminal.exe"
    function _appChainText(app, chain) {
        return [app].concat(chain).join(" ← ")
    }

    /// The same chain in words: arrows read aloud as symbol names.
    function _appChainAccessible(app, chain) {
        var parts = [app]
        for (var i = 0; i < chain.length; i += 1) {
            parts.push(tr("tray.block-notice.launched-by", "launched by {name}")
                .replace("{name}", chain[i]))
        }
        return parts.join(", ")
    }

    /// "{count} DNS servers" — the stem's plural form for `count`, chosen by
    /// the rule family the active locale file names.
    function _trCount(stem, count, fallbackOne, fallbackOther) {
        var category = Pure.pluralCategory(tr("label.plural-rule", "one-other"), count)
        var text = tr(stem + category, "")
        if (text === "") text = tr(stem + "other", count === 1 ? fallbackOne : fallbackOther)
        return text.replace("{count}", String(count))
    }

    /// How many addresses a folded row stands for, named for its reason.
    function _blockNoticeCountNoun(reason, count) {
        switch (reason) {
            case "dns-lockdown":
                return _trCount("tray.block-notice.count.dns-lockdown.", count,
                    "{count} DNS server", "{count} DNS servers")
            case "ipv6-blocked":
                return _trCount("tray.block-notice.count.ipv6-blocked.", count,
                    "{count} IPv6 address", "{count} IPv6 addresses")
            default:
                return _trCount("tray.block-notice.count.address.", count,
                    "{count} address", "{count} addresses")
        }
    }

    /// The destinations behind the rows the user left checked. An index past
    /// the listed rows cannot be checked, so it is ignored rather than mapped
    /// onto a row the user never saw.
    function _blockNoticeCheckedHosts(selectedIndexes) {
        var shown = _blockNoticeShown
        if (shown.length === 0) {
            return _blockNoticeDestination === "" ? [] : [_blockNoticeDestination]
        }
        // A single-block notice carries no checkboxes: its one destination is
        // what the button is about.
        if (shown.length === 1 || !selectedIndexes) {
            return [String(shown[0].destination || "")].filter(function(h) { return h !== "" })
        }
        var hosts = []
        for (var i = 0; i < selectedIndexes.length; i += 1) {
            var row = _blockNoticeRows[Number(selectedIndexes[i])]
            if (!row) continue
            for (var e = 0; e < row.entries.length; e += 1) {
                var host = String(row.entries[e].destination || "")
                // Only what a rule can act on: a route that is down already has one.
                if (host !== "" && hosts.indexOf(host) < 0
                        && _blockNoticeIsRouteable(row.entries[e].reason)) {
                    hosts.push(host)
                }
            }
        }
        return hosts
    }

    /// A few words per reason, for a list row where the full sentence would
    /// push the program name out of sight.
    function _blockNoticeReasonShort(reason) {
        switch (reason) {
            case "route-unavailable":
                return tr("tray.block-notice.reason-short.route-unavailable", "Connection is down")
            case "blocked-by-rule":
                return tr("tray.block-notice.reason-short.blocked-by-rule", "Denied by a rule")
            case "ipv6-blocked":
                return tr("tray.block-notice.reason-short.ipv6-blocked", "IPv6 held by leak protection")
            case "dns-lockdown":
                return tr("tray.block-notice.reason-short.dns-lockdown", "Known DNS endpoint")
            case "unattributed":
                return tr("tray.block-notice.reason-short.unattributed", "Blocked, reason unclear")
            default:
                return tr("tray.block-notice.reason-short.unspecified", "Blocked")
        }
    }

    function _blockNoticeReasonLine(reason) {
        switch (reason) {
            case "route-unavailable":
                return tr("tray.block-notice.reason.route-unavailable",
                    "The connection these addresses should go through is down right now, so none of them open. This is one notice for the whole connection.")
            case "blocked-by-rule":
                return tr("tray.block-notice.reason.blocked-by-rule",
                    "A rule denies this address directly.")
            case "ipv6-blocked":
                return tr("tray.block-notice.reason.ipv6-blocked",
                    "With leak protection set to Everything, IPv6 goes out only through the additional "
                    + "connection, and this IPv6 address could not. No rule blocked it — the switch is in Settings.")
            case "dns-lockdown":
                return tr("tray.block-notice.reason.dns-lockdown",
                    "Our DNS protection blocked a connection to a known resolver address. The same address may also serve ordinary websites; this does not prove encrypted DNS use or explain a particular site's failure. Check DNS compatibility in Routing settings; keep your routing rules enabled.")
            case "unattributed":
                return tr("tray.block-notice.reason.unattributed",
                    "NetRuleRouter blocked this address, but could not tell what exactly stopped it.")
            default:
                return tr("tray.block-notice.reason.unspecified",
                    "No further detail available.")
        }
    }

    /// What the user is told the notice is about. The destination is the one
    /// field the "hide addresses" preference covers — a screen being shared
    /// must not leak it, here or in the mute chooser's buttons.
    function _blockNoticeDestinationText() {
        return effectiveHideBlockNoticeAddresses
            ? tr("notifications.block-notice.destination-hidden", "a hidden destination")
            : Pure.displayText(_blockNoticeDestination)
    }

    /// Every value placed into a StyledText body goes through this: a path may
    /// hold `&`, and a name learned from DNS may hold `<`.
    function _escapeMarkup(text) {
        return Pure.escapeMarkup(text)
    }

    /// Whether a switch, not a rule, governs this block: the closed IPv6
    /// family and the encrypted-DNS lockdown.
    function _blockNoticeIsSwitchGoverned(reason) {
        return reason === "ipv6-blocked" || reason === "dns-lockdown"
    }

    function _blockNoticeRouteAction() {
        return {
            label: tr("tray.block-notice.action.route-to-secondary", "Through additional"),
            actionId: "block-notice-route",
            accent: true,
            // Changes routing — the next screen asks for a real yes/no before
            // anything is written.
            keepsOpen: true
        }
    }

    function _blockNoticeSnoozeMuteActions(config) {
        config.secondaryAction = {
            label: tr("tray.block-notice.action.snooze", "Snooze"),
            actionId: "block-notice-snooze",
            keepsOpen: true
        }
        config.tertiaryAction = {
            label: tr("action.dont-show", "Don't show…"),
            actionId: "block-notice-mute",
            keepsOpen: true
        }
        // No dismiss button: the corner close box and Esc still work, they
        // just answer nothing — closing this toast is not a decision.
        config.dismissActionId = "block-notice-dismiss"
        config.autoRetireMs = _promptAutoRetireMs
        return config
    }

    function _singleBlockNoticeConfig(entry) {
        var destination = String(entry.destination || "")
        var app = String(entry.app || "")
        var reason = String(entry.reason || "")
        var chain = app !== "" ? (entry.launchedBy || []) : []
        _blockNoticeDestination = destination
        _blockNoticeReason = reason
        _blockNoticeRows = Pure.groupBlockNotices([entry], _blockNoticeGroupableReasons)
        // Bold only the identifiers, never the sentence around them: the
        // markup lives here so the locale strings stay plain prose.
        var summaryParts = ["<b>" + _escapeMarkup(_blockNoticeDestinationText()) + "</b>"]
        var appShown = Pure.displayText(app)
        if (app !== "") {
            summaryParts.push(["<b>" + _escapeMarkup(appShown) + "</b>"]
                .concat(chain.map(function(n) { return tray._escapeMarkup(n) }))
                .join(" ← "))
        }
        var attemptsText = tr("tray.block-notice.attempts", "{count} attempts")
            .replace("{count}", String(entry.attempts))
        summaryParts.push(attemptsText)
        // `<br>`, not `\n`: StyledText collapses a bare newline.
        var body = summaryParts.join(" · ") + "<br>"
            + _escapeMarkup(_blockNoticeReasonLine(reason))
        var spoken = ""
        if (chain.length > 0) {
            spoken = [_blockNoticeDestinationText(), _appChainAccessible(appShown, chain),
                attemptsText].join(", ") + ". " + _blockNoticeReasonLine(reason)
        }
        // "Route unavailable" already means the address HAS a rule pointing at
        // a route — offering to add it there again would write nothing. What
        // the user can actually do is look at the route. A switch-governed
        // block gets the switch: routing it writes a rule that cannot answer.
        var routeIsDown = (reason === "route-unavailable")
        var primary = _blockNoticeIsSwitchGoverned(reason)
            ? {
                label: tr("action.open-settings", "Open settings"),
                actionId: "block-notice-open-settings",
                accent: true
            }
            : routeIsDown
            ? {
                label: tr("tray.block-notice.action.open-routes", "Open Connections"),
                actionId: "block-notice-open-routes",
                accent: true
            }
            : _blockNoticeRouteAction()
        var config = _blockNoticeSnoozeMuteActions({
            titleText: routeIsDown
                ? tr("tray.block-notice.title-route-down", "Additional connection is unavailable")
                : tr("tray.block-notice.title", "Connection blocked"),
            bodyText: body,
            bodyRichText: true,
            bodyAccessibleText: spoken,
            primaryAction: primary
        })
        if (routeIsDown) config.dismissAction = _outageListAction()
        return config
    }

    /// One notice stands for the whole outage; the list of everything it
    /// blocked lives in the main window.
    function _outageListAction() {
        return {
            label: tr("action.outage-blocks", "What was blocked"),
            actionId: "block-notice-outage-list"
        }
    }
    function _openOutageList() {
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.openMainGuiFocused !== "function") {
            console.log("tray: cannot open the outage list — bridge unavailable")
            return
        }
        nrrNativeBridge.openMainGuiFocused("outage-blocks", "", "")
    }

    /// Whether adding a rule could do anything about this block; the terminal
    /// UI asks the same function.
    function _blockNoticeIsRouteable(reason) {
        return Pure.blockNoticeOffersRoute(reason)
    }

    /// The one reason behind every row, or "" when they differ. The mute
    /// chooser offers to silence a class, and a class only exists when the
    /// whole list belongs to it.
    function _sharedBlockNoticeReason(batch) {
        var reason = batch.length > 0 ? String(batch[0].reason || "") : ""
        for (var i = 1; i < batch.length; i += 1) {
            if (String(batch[i].reason || "") !== reason) return ""
        }
        return reason
    }

    /// Every destination the notice on screen covers, including rows past the
    /// list cap: snooze and mute are about the whole batch.
    function _blockNoticeHosts() {
        var hosts = []
        for (var i = 0; i < _blockNoticeShown.length; i += 1) {
            var host = String(_blockNoticeShown[i].destination || "")
            if (host !== "" && hosts.indexOf(host) < 0) hosts.push(host)
        }
        if (hosts.length === 0 && _blockNoticeDestination !== "") {
            hosts.push(_blockNoticeDestination)
        }
        return hosts
    }

    /// Every program the notice on screen names, one spelling each.
    function _blockNoticeApps() {
        var apps = []
        var seen = {}
        for (var i = 0; i < _blockNoticeShown.length; i += 1) {
            var app = String(_blockNoticeShown[i].app || "")
            if (app === "" || seen[app.toLowerCase()]) continue
            seen[app.toLowerCase()] = true
            apps.push(app)
        }
        return apps
    }

    /// One list row. A folded row names the program and how many addresses it
    /// stands for, the addresses themselves behind "Show details"; an address
    /// row leads with the address and names the program under it.
    function _blockNoticeRowItem(row, sharedReason) {
        var entries = row.entries
        var first = entries[0]
        var app = Pure.displayText(first.app)
        var chain = app !== "" ? _blockNoticeChainOf(entries) : []
        var reasonPart = sharedReason === "" ? _blockNoticeReasonShort(first.reason) : ""
        if (row.grouped && entries.length > 1) {
            var countText = _blockNoticeCountNoun(first.reason, entries.length)
            if (first.reason === "dns-lockdown") {
                var total = entries.reduce(function(sum, entry) {
                    return sum + Number(entry.attempts || 0)
                }, 0)
                countText += " · " + tr("tray.block-notice.attempts", "{count} attempts")
                    .replace("{count}", String(total))
            }
            var addresses = entries.map(function(e) { return Pure.displayText(e.destination) })
            return {
                key: row.key,
                primaryText: app,
                secondaryText: [countText, chain.length > 0 ? "← " + chain.join(" ← ") : "",
                    reasonPart].filter(function(s) { return s !== "" }).join(" · "),
                secondaryAccessibleText: [countText].concat(chain.map(function(n) {
                        return tray.tr("tray.block-notice.launched-by", "launched by {name}")
                            .replace("{name}", n)
                    })).concat(reasonPart !== "" ? [reasonPart] : []).join(", "),
                accessibleText: _appChainAccessible(app, chain) + ", " + countText
                    + (reasonPart !== "" ? ", " + reasonPart : ""),
                detailText: effectiveHideBlockNoticeAddresses ? "" : addresses.join(", ")
            }
        }
        var appText = app !== ""
            ? app : tr("notifications.block-notice.app-unknown", "unknown application")
        var attempts = Number(first.attempts || 0) > 1
            ? tr("tray.block-notice.attempts", "{count} attempts")
                .replace("{count}", String(first.attempts))
            : ""
        var destination = effectiveHideBlockNoticeAddresses
            ? tr("notifications.block-notice.destination-hidden", "a hidden destination")
            : Pure.displayText(first.destination)
        var tail = [attempts, reasonPart].filter(function(s) { return s !== "" })
        return {
            key: row.key,
            primaryText: destination,
            secondaryText: [_appChainText(appText, chain)].concat(tail).join(" · "),
            secondaryAccessibleText: [_appChainAccessible(appText, chain)].concat(tail).join(", "),
            accessibleText: [destination, _appChainAccessible(appText, chain)].concat(tail).join(", ")
        }
    }

    /// One window for a burst of blocks.
    ///
    /// Rows are checkable because the route action is the one answer that is
    /// per address; snooze and mute stay about the whole list. Rows past the
    /// cap are counted rather than listed — a notice that fills the screen
    /// stops being read at all — and they are still covered by both.
    function _mergedBlockNoticeConfig(shown, detailsOpen) {
        _blockNoticeDestination = ""
        _blockNoticeReason = _sharedBlockNoticeReason(shown)
        // The program is what the user recognises, so it leads a folded row;
        // the reason is said once above the list when every row shares it.
        var sharedReason = _blockNoticeReason
        var rows = Pure.groupBlockNotices(shown, _blockNoticeGroupableReasons)
        var listed = Math.min(rows.length, _blockNoticeListCap)
        _blockNoticeRows = rows.slice(0, listed)
        var items = []
        var folded = false
        for (var i = 0; i < listed; i += 1) {
            items.push(_blockNoticeRowItem(rows[i], sharedReason))
            if (rows[i].grouped && rows[i].entries.length > 1) folded = true
        }

        var routeable = false
        var switchGoverned = true
        for (var r = 0; r < shown.length; r += 1) {
            if (_blockNoticeIsRouteable(shown[r].reason)) routeable = true
            if (!_blockNoticeIsSwitchGoverned(shown[r].reason)) switchGoverned = false
        }
        var primary = routeable
            ? _blockNoticeRouteAction()
            : switchGoverned
            ? {
                label: tr("action.open-settings", "Open settings"),
                actionId: "block-notice-open-settings",
                accent: true
            }
            : {
                label: tr("tray.block-notice.action.open-routes", "Open Connections"),
                actionId: "block-notice-open-routes",
                accent: true
            }

        // Only offer to tick addresses when the rows actually have ticks.
        var bodyParts = []
        if (sharedReason !== "") bodyParts.push(_escapeMarkup(_blockNoticeReasonLine(sharedReason)))
        if (routeable) {
            bodyParts.push(tr("tray.block-notice.merged.body",
                "Tick the addresses to send through the additional connection."))
        }
        if (rows.length > listed) {
            bodyParts.push(tr("notifications.block-notice.backlog.more",
                "and {count} more").replace("{count}", String(rows.length - listed)))
        }

        var config = {
            titleText: tr("tray.block-notice.merged.title",
                "{count} connections blocked").replace("{count}", String(shown.length)),
            bodyText: bodyParts.join("<br>"),
            bodyRichText: true,
            items: items,
            selectable: routeable,
            listAccessibleName: tr("tray.block-notice.merged.list-accessible-name",
                "Blocked connections"),
            primaryAction: primary
        }
        // An outage's rows lead to its full list, which the details could
        // only show the start of. Otherwise the addresses behind a folded row
        // are one press away, never while addresses are to stay hidden.
        if (sharedReason === "route-unavailable") {
            config.dismissAction = _outageListAction()
        } else if (folded && !effectiveHideBlockNoticeAddresses) {
            config.dismissAction = {
                label: detailsOpen
                    ? tr("action.hide-details", "Hide details")
                    : tr("action.show-details", "Show details"),
                actionId: "block-notice-details",
                keepsOpen: true
            }
        }
        return _blockNoticeSnoozeMuteActions(config)
    }

    /// Open Settings on the switch behind the notice, with what was blocked
    /// said next to it. The context is display-only: the window renders it and
    /// can do nothing else with it.
    function _openBlockNoticeSettings() {
        var focus = _blockNoticeSettingFocus()
        if (focus.id === "" || typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.openMainGuiFocused !== "function") {
            triggerAction("settings")
            return
        }
        nrrNativeBridge.openMainGuiFocused("settings", focus.id, JSON.stringify(focus.context))
    }

    /// "Choose…" on the VPN client offer: the window's picker.
    function _openVpnClientPicker() {
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.openMainGuiFocused !== "function") {
            triggerAction("settings")
            return
        }
        nrrNativeBridge.openMainGuiFocused("settings", "vpn-client", "{}")
    }

    /// The switch most of the shown blocks point at, and the blocks behind it.
    function _blockNoticeSettingFocus() {
        var counts = { "dns-lockdown": 0, "ipv6-blocked": 0 }
        for (var i = 0; i < _blockNoticeShown.length; i += 1) {
            var r = String(_blockNoticeShown[i].reason || "")
            if (counts[r] !== undefined) counts[r] += 1
        }
        var reason = counts["dns-lockdown"] >= counts["ipv6-blocked"] ? "dns-lockdown" : "ipv6-blocked"
        if (counts[reason] === 0) return { id: "", context: {} }
        var apps = []
        var addresses = []
        for (var j = 0; j < _blockNoticeShown.length; j += 1) {
            var e = _blockNoticeShown[j]
            if (String(e.reason || "") !== reason) continue
            var app = String(e.app || "")
            if (app !== "" && apps.indexOf(app) < 0) apps.push(app)
            var dest = String(e.destination || "")
            if (dest !== "" && addresses.indexOf(dest) < 0) addresses.push(dest)
        }
        var listedAddresses = effectiveHideBlockNoticeAddresses ? [] : addresses.slice(0, 5)
        return {
            id: reason === "dns-lockdown" ? "doh-lockdown" : "leak-protection",
            context: {
                "reason": reason,
                "apps": apps.slice(0, 3),
                "addresses": listedAddresses,
                "more": effectiveHideBlockNoticeAddresses ? 0 : addresses.length - listedAddresses.length
            }
        }
    }

    /// Queue kind of the enforcement notice on screen; "" when none. Keyed by
    /// role because the service reports each role independently — an `ok` for
    /// one must not take down the other's question — and carried as the whole
    /// kind so "nothing on screen" stays distinguishable from a roleless one.
    property string _enforcementNoticeKind: ""
    /// The connection the shown no-policy notice offers as main, by the name
    /// the interfaces list gives it; empty when it offers none.
    property string _suggestedPrimaryName: ""

    /// Roles the service last reported as not enforced. Kept apart from what is
    /// on screen: the question may have been suppressed (window in front,
    /// notifications off) and coming back out of this set is still news.
    property var _enforcementDownRoles: []

    /// How long the "a link is down" notice stays up. It used to wait for the
    /// user or for the service to report the role enforced again, which meant a
    /// user who turned their own VPN off had a window sitting there until they
    /// closed it. The state itself is not lost — the tray icon and its tooltip
    /// keep saying so, and the notice does not re-raise for the same role.
    readonly property int _enforcementNoticeMs: 45000

    /// Take the standing enforcement notice for `role` down — on screen and in
    /// the queue. The state it described is over; the question no longer has an
    /// answer worth giving.
    function _clearEnforcementNotice(role) {
        var kind = "enforcement-status:" + String(role || "")
        var kept = []
        for (var i = 0; i < _noticeQueue.length; i += 1) {
            if (_noticeQueue[i].kind !== kind) kept.push(_noticeQueue[i])
        }
        if (kept.length !== _noticeQueue.length) _noticeQueue = kept
        if (_enforcementNoticeKind === kind) {
            _enforcementNoticeKind = ""
            // `retire()` closes through a timer, so the window is still visible
            // here and the notice below queues behind it — which is exactly the
            // settling the drain timer exists to give.
            if (promptWindow && promptWindow.visible) promptWindow.retire()
        }
    }

    /// The channel carries the rules again. The browser will not say so: a page
    /// refused while the channel was down keeps its error until it is reloaded.
    function _noteEnforcementRestored(role) {
        if (!showNotifications) return
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) return
        _offerNotice("enforcement-restored", "enforcement-restored", function() {
            var config = {
                titleText: tray.tr("notifications.enforcement.restored.title",
                    "Rules are working again"),
                bodyText: tray.tr("notifications.enforcement.restored.body",
                    "Your rules work again. Reload the pages that did not open while the connection was down — press F5 on those tabs."),
                primaryAction: {
                    label: tray.tr("action.outage-blocks", "What was blocked"),
                    actionId: "enforcement-restored-outage-list"
                },
                secondaryAction: tray._noticeMuteAction("enforcement-restored"),
                // The additional route came back and nobody asked for its
                // address: the check is offered here, where the question arises.
                // Off by default, since the request leaves through the tunnel.
                tertiaryAction: (role === "secondary" && tray._externalAutoCheck === false)
                    ? { label: tray.tr("tray.external-address.offer-auto",
                            "Show its external address each time"),
                        actionId: "external-address-auto-on" }
                    : null,
                dismissActionId: "enforcement-restored-dismiss",
                autoRetireMs: tray._infoNoticeMs
            }
            _presentPrompt(config)
            tray._restoredNoticeConfig = config
            tray._restoredNoticeSerial = promptWindow.presentationSerial
        })
    }

    // ── "Restore my settings" while the window is closed ────────────────────

    /// A write of the user's the service confirmed, kept in their own settings
    /// file so a service that loses it can be offered it back.
    function _recordIntent(payload) {
        if (!rpc || typeof rpc.rpcUserSettingsIntentRecord !== "function") return
        var corr = rpc.rpcUserSettingsIntentRecord(payload)
        if (corr) rpc.registerRpcCallback(corr, function() {})
    }

    property var _settingsLostTimer: null

    /// Compared once the connect has settled: the window, when open, resyncs
    /// the binding and asks first.
    function _scheduleSettingsLostCheck() {
        if (_settingsLostTimer === null) {
            _settingsLostTimer = Qt.createQmlObject(
                "import QtQuick 2.15; Timer { interval: 6000; repeat: false }", tray,
                "settingsLostTimer")
            _settingsLostTimer.triggered.connect(function() { tray._checkSettingsLost() })
        }
        _settingsLostTimer.restart()
    }

    /// The record, the service's row with the adapters present, and its mutes;
    /// `done(null)` when any read failed.
    function _readSettingsState(done) {
        if (!bridgeAvailable || !rpc || typeof rpc.rpcUserSettingsIntentGet !== "function"
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function") {
            done(null)
            return
        }
        var intentCorr = rpc.rpcUserSettingsIntentGet()
        if (!intentCorr) { done(null); return }
        rpc.registerRpcCallback(intentCorr, function(ok, pi) {
            if (!ok || !pi || !pi["service-intent"]) { done(null); return }
            var intent = pi["service-intent"]
            var snapCorr = nrrNativeBridge.rpcSnapshotInitialGet()
            if (!snapCorr) { done(null); return }
            rpc.registerRpcCallback(snapCorr, function(okS, ps) {
                if (!okS || !ps) { done(null); return }
                var ids = Pure.presentAdapterIds(ps)
                var policy = (ps["route-policy"] || ps.routePolicy) || {}
                var mutesCorr = rpc.rpcBlockNoticeMutesList()
                if (!mutesCorr) { done(null); return }
                rpc.registerRpcCallback(mutesCorr, function(okM, pm) {
                    if (!okM || !pm) { done(null); return }
                    done({ intent: intent, policy: policy, adapters: ids, mutes: pm.mutes || [] })
                })
            })
        })
    }

    /// The route-policy keys the user is asked about: the protection that goes
    /// back on its own is not among them.
    function _settingsLostKeys(state) {
        var intentPolicy = state.intent["route-policy"] || {}
        var automatic = Pure.routePolicyProtectionToRestore(intentPolicy, state.policy)
        return Pure.routePolicyIntentDivergence(intentPolicy, state.policy).filter(function(k) {
            return automatic.indexOf(k) < 0
        })
    }

    /// Protection the record holds on and the service lost goes back on at
    /// once, unasked, as the window does; only ever switched ON this way.
    /// `done(ok)` runs after the write, or at once when nothing was lost.
    function _restoreProtection(state, done) {
        var intentPolicy = state.intent["route-policy"] || {}
        var req = Pure.routePolicyProtectionRestore(intentPolicy, state.policy)
        if (req === null) { done(true); return }
        var keys = req["apply-only"].slice()
        if (typeof nrrNativeBridge.rpcRoutePolicyUpdate !== "function") { done(false); return }
        var corr = nrrNativeBridge.rpcRoutePolicyUpdate(req)
        if (!corr) { done(false); return }
        rpc.registerRpcCallback(corr, function(ok, p, code) {
            if (!ok) {
                console.log("tray settings-restore: protection not restored:", code)
                done(false)
                return
            }
            console.log("tray settings-restore: protection switched back on, keys=" + keys.join(","))
            var merge = {}
            for (var k = 0; k < keys.length; k += 1) merge[keys[k]] = req[keys[k]]
            tray._recordIntent({ "namespace": "route-policy", "merge": merge })
            tray._noteProtectionRestored(keys)
            done(true)
        })
    }

    function _protectionSettingName(key) {
        if (key === "leak-protection")
            return tr("settings.routing.kill-switch.title", "Leak protection")
        if (key === "doh-lockdown-enabled")
            return tr("settings.routing.doh-lockdown.label", "Block browser DoH/DoT")
        if (key === "kill-switch-strict-shared-ips")
            return tr("settings.routing.kill-switch.shared-strict-label",
                "Strict: no exceptions while the additional connection is down (some ordinary sites may stop opening)")
        return tr("notifications.settings-lost.other-setting", "another routing setting")
    }

    function _noteProtectionRestored(keys) {
        var names = []
        for (var i = 0; i < keys.length; i += 1) names.push(_protectionSettingName(keys[i]))
        _presentOrQueue("protection-restored", function() {
            _presentPrompt({
                titleText: tray.tr("notifications.protection-restored.title",
                    "Protection restored after a service failure"),
                bodyText: tray.tr("notifications.protection-restored.body",
                        "The service had lost these settings and they were switched back on: {settings}.")
                    .replace("{settings}", names.join(", ")),
                dismissActionId: "settings-restored-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    function _checkSettingsLost() {
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) return
        _readSettingsState(function(state) {
            if (state === null) return
            tray._restoreProtection(state, function() {})
            var keys = tray._settingsLostKeys(state)
            var mutes = Pure.noticeMutesToRestore(state.intent["notice-mutes"], state.mutes,
                                                  Date.now())
            var count = keys.length + (mutes.length > 0 ? 1 : 0)
            if (count === 0) return
            tray._presentOrQueue("settings-lost", function() {
                _presentPrompt({
                    titleText: tray.tr("notifications.settings-lost.title",
                        "The service does not have your settings"),
                    bodyText: tray.tr("tray.settings-lost.body",
                            "This happens after the service was reinstalled or its data was reset. Settings missing: {count}.")
                        .replace("{count}", String(count)),
                    primaryAction: {
                        label: tray.tr("notifications.settings-lost.action", "Restore my settings"),
                        actionId: "settings-lost-restore"
                    },
                    dismissActionId: "settings-lost-dismiss",
                    autoRetireMs: tray._promptAutoRetireMs
                })
            })
        })
    }

    /// "Restore my settings" from the tray: the protection first, should its
    /// unasked write have failed, then the window's one write, then the mutes.
    function _restoreSettings() {
        _readSettingsState(function(state) {
            if (state === null) { tray._noteSettingsRestored(false, [], false); return }
            var protection = Pure.routePolicyProtectionToRestore(state.intent["route-policy"] || {},
                                                                 state.policy)
            tray._restoreProtection(state, function(protectedOk) {
                if (!protectedOk) { tray._noteSettingsRestored(false, [], false); return }
                tray._restoreAskedSettings(state, protection.length > 0)
            })
        })
    }

    function _restoreAskedSettings(state, restoredAny) {
        var plan = Pure.routePolicyRestorePlan(state.intent["route-policy"] || {},
                                               state.policy, state.adapters)
        var mutes = Pure.noticeMutesToRestore(state.intent["notice-mutes"], state.mutes,
                                              Date.now())
        var missing = []
        for (var i = 0; i < plan.missing.length; i += 1) missing.push(String(plan.missing[i].name))
        var anything = restoredAny || plan.keys.length > 0 || mutes.length > 0
        var restoreMutes = function(at) {
            if (at >= mutes.length) { tray._noteSettingsRestored(true, missing, anything); return }
            var corr = rpc.rpcBlockNoticeMutesSet(mutes[at])
            if (!corr) { tray._noteSettingsRestored(false, missing, anything); return }
            rpc.registerRpcCallback(corr, function(ok, p) {
                if (!ok) { tray._noteSettingsRestored(false, missing, anything); return }
                if (at === mutes.length - 1)
                    tray._recordIntent({ "namespace": "notice-mutes",
                                         "value": (p && p.mutes) || [] })
                restoreMutes(at + 1)
            })
        }
        if (plan.request === null) { restoreMutes(0); return }
        var writeCorr = nrrNativeBridge.rpcRoutePolicyUpdate(plan.request)
        if (!writeCorr) { tray._noteSettingsRestored(false, missing, anything); return }
        rpc.registerRpcCallback(writeCorr, function(ok) {
            if (!ok) { tray._noteSettingsRestored(false, missing, anything); return }
            var merge = {}
            for (var k = 0; k < plan.keys.length; k += 1)
                merge[plan.keys[k]] = plan.request[plan.keys[k]]
            tray._recordIntent({ "namespace": "route-policy", "merge": merge })
            restoreMutes(0)
        })
    }

    /// `restoredAny` false with `ok`: nothing was sent, because the service
    /// had it all or the adapters are gone — "restored" would be a lie.
    function _noteSettingsRestored(ok, missing, restoredAny) {
        var body = !ok
            ? tray.tr("tray.settings-restore-failed",
                "Your settings could not be restored. Open the app to try again.")
            : restoredAny
                ? tray.tr("status.settings-restored", "Your settings were restored.")
                : (missing.length > 0 ? ""
                    : tray.tr("status.settings-restore-nothing",
                        "The service already has your settings."))
        if (missing.length > 0) {
            body += (body === "" ? "" : " ")
                + tray.tr("status.settings-restore-adapter-missing",
                    "Not restored: the adapter {name} is not on this computer now.")
                .replace("{name}", Pure.displayTextList(missing).join(", "))
        }
        tray._presentOrQueue("settings-restored", function() {
            _presentPrompt({
                titleText: tray.tr("notifications.settings-lost.action", "Restore my settings"),
                bodyText: body,
                dismissActionId: "settings-restored-dismiss",
                autoRetireMs: tray._infoNoticeMs
            })
        })
    }

    /// The rule landed, but the page it was offered for still holds its old
    /// connections — only a reload moves it onto the new route.
    function _noteReloadAfterAccept() {
        _presentOrQueue("auto-rules-reload", function() {
            _presentPrompt({
                titleText: tray.tr("tray.auto-rules.reload.title", "Rule applied"),
                bodyText: tray.tr("rules.suggestions.accept.reload-page",
                    "The rule is applied. Reload the page you were on (F5) so it takes effect."),
                dismissActionId: "auto-rules-reload-dismiss",
                autoRetireMs: tray._infoNoticeMs
            })
        })
    }

    /// The last state announced per role, so a service that keeps reporting the
    /// same outage does not re-raise the same window every time the notice
    /// retires. Mutated in place: nothing binds to it.
    property var _enforcementShownByRole: ({})

    /// Policy stopped being enforced for this user. The notice retires on a
    /// timer — a user who switched their own tunnel off should not have to
    /// close a window about it — but it is announced ONCE per state: the tray
    /// icon and its tooltip go on saying so, which is what keeps "your rules
    /// are not applied" from going invisible for a whole session.
    // ── Local networks waiting for an answer ─────────────────────────────────
    //
    // A hypervisor installed months into using the app creates its network
    // quietly, and the service exempts it from the kill-switch on its own. That
    // is nearly always the right answer, but the user still gets to confirm it,
    // and the window may not be open for weeks. Asked once a day at most.

    property real _localNetworkAskedAtMs: 0
    readonly property real _localNetworkAskIntervalMs: 24 * 60 * 60 * 1000

    function _checkPendingLocalNetworks() {
        if (!localNetworksSupported) return
        if (!showNotifications) return
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.rpcLocalNetworksGet !== "function") return
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) return
        var corr = rpc.rpcLocalNetworksGet()
        if (!corr || corr === "") return
        rpc.registerRpcCallback(corr, function(ok, payload) {
            if (!ok || !payload) return
            var pending = (payload.networks || []).filter(function(n) {
                return n && n["decided-by-user"] !== true
            })
            if (pending.length === 0) return
            tray._localNetworkAskedAtMs = Date.now()
            var first = pending[0] || {}
            var body = (first.allowed === true
                ? tray.tr("notifications.local-networks.body",
                    "{cidr} on {adapter} stays reachable while leak protection blocks traffic. Keep it that way?")
                : tray.tr("notifications.local-networks.body-open",
                    "Your home network's IPv6 addresses {cidr} on {adapter} are closed while leak protection blocks traffic. Open them to devices on this network?"))
                .replace("{cidr}", String(first.cidr || ""))
                .replace("{adapter}", Pure.displayText(first.adapter))
            tray._offerNotice("local-networks", "local-networks", function() {
                _presentPrompt({
                    titleText: tray.tr("notifications.local-networks.title",
                        "A local network was found"),
                    bodyText: body,
                    primaryAction: {
                        label: tray.tr("action.open-settings", "Open settings"),
                        actionId: "block-notice-open-settings",
                        accent: true
                    },
                    secondaryAction: tray._noticeMuteAction("local-networks"),
                    dismissActionId: "enforcement-dismiss",
                    autoRetireMs: tray._promptAutoRetireMs
                })
            })
        })
    }

    property Timer _localNetworkAskTimer: Timer {
        interval: tray._localNetworkAskIntervalMs
        running: true
        repeat: true
        triggeredOnStart: true
        onTriggered: tray._checkPendingLocalNetworks()
    }

    /// The service moved the additional connection onto the adapter the VPN
    /// came up on; the tray names it while the window is not on screen.
    function _onAdditionalConnectionMoved(event) {
        var adapter = String(event["adapter-name"] || "")
        if (adapter === "") return
        if (!showNotifications) {
            console.log("tray additional-moved notice: suppressed — notifications are off")
            return
        }
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) return
        tray._presentOrQueue("additional-moved", function() {
            _presentPrompt({
                titleText: tr("notifications.additional-moved.title",
                    "The additional connection moved"),
                bodyText: tr("notifications.additional-moved.body",
                        "Your VPN came up on {adapter}, so the additional connection now uses it and your rules go through it. The choice is saved.")
                    .replace("{adapter}", Pure.displayText(adapter)),
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// The main link reported a "local" network far wider than any local
    /// network can be; the service already refuses it and decides WHEN to
    /// say so (once a day per segment). The tray names the link and the
    /// number, while the window is not on screen to carry the card itself.
    function _onLocalNetworkTooWide(event) {
        var adapter = String(event["adapter-name"] || "")
        var network = String(event["network"] || "")
        if (network === "") return
        if (!showNotifications) {
            console.log("tray local-network-too-wide notice: suppressed — notifications are off")
            return
        }
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) return
        tray._presentOrQueue("local-network-too-wide", function() {
            _presentPrompt({
                titleText: tr("notifications.local-network-too-wide.title",
                    "This network looks suspicious"),
                bodyText: tr("notifications.local-network-too-wide.body",
                        "{adapter} reports {network} as its local network — far wider than any local network can be. It is not treated as local: devices on it stay blocked while leak protection is on, and sites inside it still follow your rules.")
                    .replace("{adapter}", Pure.displayText(adapter))
                    .replace("{network}", Pure.displayText(network)),
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// A tunnel is up and nothing is bound to the additional route, so every
    /// rule naming it does nothing. The service decides WHEN to say this (once
    /// a day per connection, personal clients only); the tray only shows it.
    function _onUnassignedTunnel(event) {
        var adapter = String(event["adapter-name"] || "")
        if (adapter === "") return
        if (!showNotifications) {
            console.log("tray unassigned-tunnel notice: suppressed — notifications are off")
            return
        }
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) return
        _offerNotice("unassigned-tunnel", "unassigned-tunnel", function() {
            _presentPrompt({
                titleText: tr("notifications.unassigned-tunnel.title",
                    "The additional connection is not chosen"),
                bodyText: tr("notifications.unassigned-tunnel.body",
                        "{adapter} is up, but no additional connection is chosen — so the sites your rules send there will not open.")
                    .replace("{adapter}", Pure.displayText(adapter)),
                primaryAction: {
                    label: tr("notifications.unassigned-tunnel.action", "Assign it now"),
                    actionId: "enforcement-open-interfaces",
                    accent: true
                },
                secondaryAction: tray._noticeMuteAction("unassigned-tunnel"),
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// Notices the window carries in its own list: the tray raises them only
    /// while no window is on screen. A window closed to the tray exits, so
    /// "not visible" is "not running" too.
    function _windowOnScreen() {
        var presence = guiPresence ? guiPresence.read() : { windowVisible: false }
        return presence.windowVisible === true
    }

    /// The system DNS left redirected: said when it appears, with the way out,
    /// while no window is on screen to say it. A dismissed notice stays down
    /// while the state lasts.
    property bool _systemDnsNoticeRaised: false
    function _onSystemDnsReading(notRestored) {
        var step = Pure.systemDnsNoticeStep(_systemDnsNoticeRaised, notRestored)
        _systemDnsNoticeRaised = step.raised
        if (!step.raise || !showNotifications || _windowOnScreen()) return
        _presentOrQueue("system-dns-not-restored", function() {
            _presentPrompt({
                titleText: tr("notifications.system-dns-not-restored.title",
                    "Sites may not open by name"),
                bodyText: tr("notifications.system-dns-not-restored.body",
                    "NetRuleRouter could not hand the system DNS settings back. Restore network removes what the service left behind."),
                primaryAction: {
                    label: tr("settings.service.recovery.action", "Restore network"),
                    actionId: "system-dns-open-restore-network",
                    accent: true
                },
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// This user's saved rules do not read, so the last applied ones hold:
    /// said once while no window is on screen to say it, with the way to the
    /// details; a notice still waiting goes once they read again.
    property bool _rulesBookNoticeRaised: false
    function _onRulesBookReading(unreadable) {
        var step = Pure.rulesBookNoticeStep(_rulesBookNoticeRaised, unreadable)
        _rulesBookNoticeRaised = step.raised
        if (!step.raised) {
            var kept = _noticeQueue.filter(function(n) { return n.kind !== "rules-book-unreadable" })
            if (kept.length !== _noticeQueue.length) _noticeQueue = kept
        }
        if (!step.raise || !showNotifications || _windowOnScreen()) return
        _presentOrQueue("rules-book-unreadable", function() {
            if (!tray._rulesBookNoticeRaised) {
                tray._scheduleDrain()
                return
            }
            _presentPrompt({
                titleText: tr("notifications.rules-book-unreadable.title",
                    "Your saved rules cannot be read"),
                bodyText: tr("notifications.rules-book-unreadable.body",
                    "Your saved rules cannot be read; the last applied rules stay in force. Changes will not apply until this is fixed."),
                primaryAction: {
                    label: tr("action.open-diagnostics", "Open diagnostics"),
                    actionId: "rules-book-open-diagnostics",
                    accent: true
                },
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// The pushes fire on change only: a tray that subscribed later, or lost
    /// frames, reads the standing state from the snapshot.
    function _readStandingState() {
        if (!bridgeAvailable || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function") {
            return
        }
        var corr = nrrNativeBridge.rpcSnapshotInitialGet()
        if (!corr) return
        rpc.registerRpcCallback(corr, function(ok, payload) {
            if (!ok || !payload) return
            tray._onRulesBookReading(payload["rules-book-unreadable"] === true)
            var policy = payload["route-policy"] || {}
            var level = Pure.routePolicyEffective(policy, "leak-protection")
            if (level) tray._leakProtection = level
            tray._readLinkPolicy(policy)
            tray._onVpnClientAwaitingConfirmation(
                { clients: payload["pending-vpn-clients"] || [] })
            tray._onVpnGatewayAwaitingConfirmation(
                { gateways: payload["pending-vpn-gateways"] || [] })
        })
    }

    /// A work VPN that lets only its own DNS answer pauses our name handling:
    /// said once while no window is on screen to say it.
    property bool _dnsForeignNoticeRaised: false
    function _onDnsForeignReading(foreignOnly) {
        var step = Pure.dnsUpstreamForeignNoticeStep(_dnsForeignNoticeRaised, foreignOnly)
        _dnsForeignNoticeRaised = step.raised
        if (!step.raise || !showNotifications || _windowOnScreen()) return
        _presentOrQueue("dns-foreign-only", function() {
            _presentPrompt({
                titleText: tr("notifications.dns-foreign-only.title",
                    "Name handling is paused by your VPN"),
                bodyText: tr("notifications.dns-foreign-only.body",
                    "Your work VPN only lets its own DNS answer, so NetRuleRouter's name handling is paused until another DNS answers. Rules by site name may not apply meanwhile. Disconnect the VPN, or ask its administrator to allow other DNS servers."),
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// The service stopped though nobody here asked for it: said once, with the
    /// two ways out. The window shows the same as a banner while it is open.
    property bool _serviceWasRunning: false
    property bool _serviceLossRaised: false
    function _onServiceStateForLoss() {
        var slug = _serviceStatusSlug(serviceStatus)
        if (slug === "running") _serviceWasRunning = true
        var expected = typeof nrrServiceController !== "undefined" && nrrServiceController
            && typeof nrrServiceController.stopWasExpected === "function"
            && nrrServiceController.stopWasExpected()
        var step = Pure.serviceLossStep(_serviceLossRaised, slug, _serviceWasRunning,
            expected === true, supports("killSwitch"))
        _serviceLossRaised = step.raised
        if (!step.raise || !showNotifications || _windowOnScreen()) return
        var canRestore = step.actions.indexOf("restore-network") >= 0
        _presentOrQueue("service-lost", function() {
            var config = {
                titleText: tr("notifications.service-lost.title",
                    "The service stopped"),
                bodyText: canRestore
                    ? tr("notifications.service-lost.body",
                        "The NetRuleRouter service stopped unexpectedly, so your rules are not applied. Start it again, or restore network access if the connection is cut.")
                    : tr("notifications.service-lost.body-start-only",
                        "The NetRuleRouter service stopped unexpectedly, so your rules are not applied."),
                primaryAction: {
                    label: tr("tray.menu.start-service", "Start service"),
                    actionId: "service-lost-start",
                    accent: true
                },
                dismissActionId: "service-lost-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            }
            if (canRestore) {
                config.secondaryAction = {
                    label: tr("settings.service.recovery.action", "Restore network"),
                    actionId: "service-lost-restore"
                }
            }
            _presentPrompt(config)
        })
    }

    /// A forwarded network (WSL, a container or VM bridge) came up and the user
    /// has not said what it gets while the tunnel is down: asked while no window
    /// is on screen. Read on an adapter change, the policy only once one is up.
    property bool _forwardedNoticeRaised: false
    function _checkForwarded() {
        if (!supports("forwardedTrafficGuard")) return
        if (!bridgeAvailable || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInterfacesGet !== "function"
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function") {
            return
        }
        var corr = nrrNativeBridge.rpcSnapshotInterfacesGet()
        rpc.registerRpcCallback(corr, function(ok, payload) {
            if (!ok || !payload) return
            if (!Pure.forwardingPresent(payload.rows || [])) {
                tray._onForwardedReading(false, false, "")
                return
            }
            var readCorr = nrrNativeBridge.rpcSnapshotInitialGet()
            tray.rpc.registerRpcCallback(readCorr, function(ok2, p2) {
                if (!ok2 || !p2) return
                var policy = p2["route-policy"] || p2.routePolicy || {}
                tray._onForwardedReading(true, !!policy.secondary,
                    String(policy["forwarded-outage"] || ""))
            })
        })
    }
    function _onForwardedReading(present, routed, answer) {
        var step = Pure.forwardedNoticeStep(_forwardedNoticeRaised, present, routed, answer)
        _forwardedNoticeRaised = step.raised
        if (!step.raise || !showNotifications || _windowOnScreen()) return
        _presentOrQueue("forwarded-traffic", function() {
            _presentPrompt({
                titleText: tr("notifications.forwarded-traffic.title", "WSL or containers are running"),
                bodyText: tr("notifications.forwarded-traffic.body",
                    "Choose what WSL, containers and virtual machines get when the additional connection goes down. Until you choose, they are protected like this computer."),
                primaryAction: {
                    label: tr("action.configure", "Configure"),
                    actionId: "forwarded-traffic-open-settings",
                    accent: true
                },
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._promptAutoRetireMs
            })
        })
    }
    property Timer _forwardedStartCheck: Timer {
        interval: 30000
        running: true
        repeat: false
        onTriggered: tray._checkForwarded()
    }

    /// Two of the user's rules claim the same traffic for both routes. The
    /// tray's own add-rule form can do that with no window open to say so.
    function _onRuleDuplicatesDetected(event) {
        var count = Number(event.count || 0)
        if (!(count > 0)) return
        if (!showNotifications || !notifyRuleDuplicates) {
            console.log("tray rule-duplicates: suppressed — this notice kind is silenced")
            return
        }
        if (_windowOnScreen()) return
        var sample = String(event.sample || "")
        _presentOrQueue("rule-duplicates", function() {
            _presentPrompt({
                titleText: tr("notifications.rule-duplicates.title",
                    "A rule is set on both connections"),
                bodyText: tr("notifications.rule-duplicates.body",
                        "{count} of your rules are enabled on both connections, starting with {sample}. Which one carries the traffic is decided by evaluation order.")
                    .replace("{count}", String(count))
                    .replace("{sample}", sample),
                primaryAction: {
                    label: tr("action.open-rules", "Open rules"),
                    actionId: "rule-duplicates-open-rules",
                    accent: true
                },
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// A confirmed rule's term ran out: the protection of system programs holds
    /// it again. Said once, with the window closed; the window says it itself.
    function _onRuleOverridesEnded(event) {
        var ended = []
        var raw = event.expired || []
        for (var i = 0; i < raw.length; i += 1) {
            var value = String(raw[i] || "")
            if (value !== "") ended.push(Pure.displayText(value))
        }
        var cause = String(event.cause || "")
        var withdrawn = cause === "crash-loop"
        var recheck = cause === "services-changed"
        if ((ended.length === 0 && !withdrawn) || !showNotifications) return
        if (_windowOnScreen()) return
        _presentOrQueue("rule-override-ended", function() {
            _presentPrompt({
                titleText: withdrawn
                    ? tr("notifications.rule-override-withdrawn.title",
                        "Confirmations were withdrawn")
                    : recheck
                        ? tr("notifications.rule-override-recheck.title",
                            "A rule needs a new confirmation")
                        : tr("notifications.rule-override-ended.title",
                            "The protection holds a rule again"),
                bodyText: withdrawn
                    ? tr("notifications.rule-override-withdrawn.body",
                        "Confirmations of protected rules were withdrawn: the service stopped unexpectedly several times in a row. The rules are not applied until you confirm them again in the rules list.")
                    : (recheck
                        ? tr("notifications.rule-override-recheck.body",
                            "A service now runs what {rules} takes, which your confirmation did not cover. The rule is not applied until you confirm it again in the rules list.")
                        : tr("notifications.rule-override-ended.body",
                            "The term you confirmed has ended for {rules}. The rule is not applied until you confirm it again in the rules list."))
                    .replace("{rules}", ended.join(", ")),
                primaryAction: {
                    label: tr("action.open-rules", "Open rules"),
                    actionId: "rule-duplicates-open-rules",
                    accent: true
                },
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// A new application rule spends its first minutes learning the program's
    /// addresses; with no window open, nothing else explains the refusals.
    function _onAppRuleLearning(event) {
        var apps = []
        var raw = event.apps || []
        for (var i = 0; i < raw.length; i += 1) {
            var name = String(raw[i] || "")
            if (name !== "") apps.push(name)
        }
        if (apps.length === 0 || !showNotifications) return
        if (_windowOnScreen()) return
        _presentOrQueue("app-rule-learning", function() {
            _presentPrompt({
                titleText: tr("notifications.app-rule-learning.title",
                    "New application rule is settling in"),
                bodyText: tr("notifications.app-rule-learning.body",
                        "{apps}: the service is still learning which addresses this program uses, so its first connection attempts may fail. Restart the program if it is already open.")
                    .replace("{apps}", Pure.displayTextList(apps).join(", ")),
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// A VPN-named program leak protection does not trust by place. The
    /// question itself is asked in the window; the tray says it is waiting
    /// there, and only while the window is not on screen.
    property var _vpnClientsAsked: []
    function _onVpnClientAwaitingConfirmation(event) {
        var offers = Pure.vpnClientTrustOffers(event.clients || [])
        var step = Pure.standingOfferStep(_vpnClientsAsked,
            offers.map(function(o) { return o.exePath }))
        _vpnClientsAsked = step.shown
        if (!step.raise || !showNotifications) return
        if (_windowOnScreen()) return
        var names = []
        for (var i = 0; i < offers.length; i += 1) names.push(Pure.displayText(offers[i].name))
        _presentOrQueue("vpn-client-trust", function() {
            _presentPrompt({
                titleText: tr("notifications.vpn-client-trust.title", "Is this your VPN?"),
                bodyText: tr("notifications.vpn-client-trust.tray-body",
                        "{apps} looks like a VPN client, but it is not installed in a protected program folder. Open NetRuleRouter to confirm it, or leak protection keeps blocking it while the additional connection is down.")
                    .replace("{apps}", names.join(", ")),
                primaryAction: {
                    label: tr("action.open-main-window", "Open NetRuleRouter"),
                    actionId: "vpn-client-trust-open-window",
                    accent: true
                },
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// Another VPN's server stopped on the main link: asked in the window,
    /// announced here only while the window is not on screen.
    property var _vpnGatewaysAsked: []
    function _onVpnGatewayAwaitingConfirmation(event) {
        var offers = Pure.vpnGatewayOffers(event.gateways || [])
        var step = Pure.standingOfferStep(_vpnGatewaysAsked,
            offers.map(function(o) { return o.address }))
        _vpnGatewaysAsked = step.shown
        if (!step.raise || !showNotifications) return
        if (_windowOnScreen()) return
        var addresses = []
        for (var i = 0; i < offers.length; i += 1) addresses.push(Pure.displayText(offers[i].address))
        _presentOrQueue("vpn-gateway-trust", function() {
            _presentPrompt({
                titleText: tr("notifications.vpn-gateway-trust.title", "Let this VPN connect?"),
                bodyText: tr("notifications.vpn-gateway-trust.tray-body",
                        "A VPN is waiting for your answer in the NetRuleRouter window: leak protection stopped it from reaching its server {addresses}.")
                    .replace("{addresses}", addresses.join(", ")),
                primaryAction: {
                    label: tr("action.open-main-window", "Open NetRuleRouter"),
                    actionId: "vpn-client-trust-open-window",
                    accent: true
                },
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// Leak protection is not what the user's settings ask for, or is in force
    /// because of another user's. The reason picks the sentence; one this
    /// build does not know has none and is dropped rather than shown raw.
    function _onProtectionCoverageChanged(event) {
        var body = _protectionCoverageText(String(event.reason || ""))
        if (body === "") {
            console.log("tray protection-coverage: unknown reason ignored")
            return
        }
        if (!showNotifications) return
        if (_windowOnScreen()) return
        _presentOrQueue("protection-coverage", function() {
            _presentPrompt({
                titleText: tr("notifications.protection-coverage.title",
                    "Leak protection coverage changed"),
                bodyText: body,
                primaryAction: {
                    label: tr("action.open-settings", "Open settings"),
                    actionId: "protection-coverage-open-settings",
                    accent: true
                },
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// The sentence for a protection-coverage reason, "" for an unknown one.
    function _protectionCoverageText(reason) {
        if (reason === "blanket-block-not-armed")
            return tr("status.protection.blanket-block-not-armed",
                "Leak protection \"Everything\" is not in force yet: the address of the additional connection is unknown, and blocking everything without it would cut that connection too. Traffic outside your rules is not blocked.")
        if (reason === "machine-wide-cut-by-another-user")
            return tr("status.protection.machine-wide-cut-by-another-user",
                "Another user of this computer switched on leak protection. Part of it cannot be limited to one account, so IPv6 and ping are off for everyone until they switch it off.")
        return ""
    }

    /// Frames were dropped (by the client or the service), or the client
    /// re-subscribed after a reconnect: whatever the tray derived from pushes
    /// may be behind, so it is re-read, once per burst of gaps.
    function _onPushGap() { _pushGapRereadTimer.restart() }

    property Timer _pushGapRereadTimer: Timer {
        interval: 500
        repeat: false
        onTriggered: tray._rereadAfterPushGap()
    }

    function _rereadAfterPushGap() {
        _refreshRoutingPaused()
        // A quick restart into another build leaves the SCM status unchanged.
        _refreshContractSkew()
        _refreshEnforcementState()
        verifyVerdicts.refresh()
        _checkForwarded()
        _readStandingState()
        _refreshAutoRulePendingCount()
        // A lost revision change: with the window closed the linked files
        // still follow the rules in force.
        boundFileWriter.mirrorServiceIntoFiles()
    }

    /// The menu's count of waiting suggestions, without raising the prompt.
    function _refreshAutoRulePendingCount() {
        if (!bridgeAvailable || !rpc
                || typeof rpc.rpcAutoRuleCandidatesList !== "function") return
        var corr = rpc.rpcAutoRuleCandidatesList()
        if (!corr || corr === "") return
        rpc.registerRpcCallback(corr, function(ok, payload) {
            if (ok && payload) tray._autoRulePendingCount = Number(payload["pending-count"] || 0)
        })
    }

    function _refreshRoutingPaused() {
        if (!bridgeAvailable || !rpc) return
        var corr = nrrNativeBridge.rpcRoutingPauseGet()
        if (!corr || corr === "") return
        rpc.registerRpcCallback(corr, function(ok, p) {
            if (ok && p && typeof p.paused !== "undefined") {
                tray.routingPaused = !!p.paused
                tray._takePauseTerm(p)
            }
        })
    }

    /// The set of held destinations last announced ("" while none is held),
    /// so the same set is not raised twice.
    property string _routesHeldShown: ""

    /// Some of this user's destinations follow another signed-in user's route.
    /// Said once per change; when it ends, a notice still waiting is dropped.
    function _onRoutesHeldByAnotherUser(event) {
        var count = Number(event.count || 0)
        var sample = (event.sample instanceof Array) ? event.sample : []
        if (count <= 0) {
            _routesHeldShown = ""
            var kept = _noticeQueue.filter(function(n) { return n.kind !== "routes-held" })
            if (kept.length !== _noticeQueue.length) _noticeQueue = kept
            return
        }
        var signature = String(count) + "|" + sample.join(",")
        if (_routesHeldShown === signature) return
        _routesHeldShown = signature
        if (!showNotifications) {
            console.log("tray routes-held notice: suppressed — notifications are off")
            return
        }
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) return
        _offerNotice("routes-held", "routes-held", function() {
            if (tray._routesHeldShown !== signature) {
                tray._scheduleDrain()
                return
            }
            _presentPrompt({
                titleText: tr("notifications.routes-held.title",
                    "Some addresses follow another user's connection"),
                bodyText: tr("notifications.routes-held.body",
                        "Another user signed in to this computer already routes some addresses from your rules through a different connection. Addresses affected: {count}. While that user stays signed in, these addresses follow their connection, or are blocked for you if leak protection is on. Among them: {list}.")
                    .replace("{count}", String(count))
                    .replace("{list}", sample.join(", ")),
                secondaryAction: tray._noticeMuteAction("routes-held"),
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// The connection last announced as carrying this user's traffic for
    /// another user ("" while it does not), so the same is not raised twice.
    property string _trafficCarriedShown: ""

    /// What this user's rules do not route rides another signed-in user's
    /// tunnel. Said once per change; when it ends, a notice still waiting is
    /// dropped.
    function _onTrafficCarriedByAnotherUser(event) {
        if (event.carried !== true) {
            _trafficCarriedShown = ""
            var kept = _noticeQueue.filter(function(n) { return n.kind !== "traffic-carried" })
            if (kept.length !== _noticeQueue.length) _noticeQueue = kept
            return
        }
        var link = Pure.displayText(String(event.link || ""))
        var signature = "carried|" + link
        if (_trafficCarriedShown === signature) return
        _trafficCarriedShown = signature
        if (!showNotifications) {
            console.log("tray traffic-carried notice: suppressed, notifications are off")
            return
        }
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) return
        _offerNotice("traffic-carried", "traffic-carried", function() {
            if (tray._trafficCarriedShown !== signature) {
                tray._scheduleDrain()
                return
            }
            var body = link !== ""
                ? tr("notifications.traffic-carried.body",
                    "Another user of this computer signed in before you and sends all their traffic through \"{link}\". On this computer that applies to everyone, so whatever your rules do not send through your additional connection goes through \"{link}\" too. To avoid this, sign in before that user, or ask them to send only chosen sites there.")
                    .replace("{link}", function() { return link })
                : tr("notifications.traffic-carried.body-unnamed",
                    "Another user of this computer signed in before you and sends all their traffic through their own connection (for example a VPN). On this computer that applies to everyone, so whatever your rules do not send through your additional connection goes through it too. To avoid this, sign in before that user, or ask them to send only chosen sites there.")
            _presentPrompt({
                titleText: tr("notifications.traffic-carried.title",
                    "Your traffic goes through another user's connection"),
                bodyText: body,
                secondaryAction: tray._noticeMuteAction("traffic-carried"),
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    /// A link whose drops were each too short to tell, but keep coming. The
    /// service says it once and again only after the link held.
    function _onLinkKeepsDropping(event) {
        if (!showNotifications) {
            console.log("tray link-keeps-dropping notice: suppressed, notifications are off")
            return
        }
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) return
        var role = String(event.role || "")
        _offerNotice("link-keeps-dropping", "link-keeps-dropping:" + role, function() {
            _presentPrompt({
                titleText: role === "primary"
                    ? tr("notifications.link-keeps-dropping.title-primary",
                        "The main connection keeps dropping")
                    : tr("notifications.link-keeps-dropping.title-secondary",
                        "The additional connection keeps dropping"),
                bodyText: tr("notifications.link-keeps-dropping.body",
                    "It went down and came back several times in the last two minutes. Your rules stayed in force, but pages may have failed to load in between. Check the cable, the Wi-Fi or the VPN."),
                primaryAction: {
                    label: tr("notifications.enforcement.action", "Open Connections"),
                    actionId: "enforcement-open-interfaces",
                    accent: true
                },
                secondaryAction: tray._noticeMuteAction("link-keeps-dropping"),
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        })
    }

    function _onEnforcementStatusChanged(event) {
        var status = String(event.status || "")
        var role = String(event.role || "")
        if (Pure.secondaryLinkEnded(status, role)) _withdrawSecondaryExternal()
        var wasDown = _enforcementDownRoles.indexOf(role) >= 0
        if (status === "" || status === "ok") {
            _clearEnforcementNotice(role)
            var previous = String(_enforcementShownByRole[role] || "")
            delete _enforcementShownByRole[role]
            if (wasDown) {
                _enforcementDownRoles = _enforcementDownRoles.filter(
                    function(r) { return r !== role })
                if (Pure.enforcementRestoreIsNews(previous)) _noteEnforcementRestored(role)
                if (role === "secondary") _maybeOfferVpnClient()
            }
            return
        }
        // Not up since the service started and still within its wait: the
        // VPN is coming up, which is neither an outage now nor news later.
        if (event.quiet === true) {
            _enforcementDownRoles = _enforcementDownRoles.filter(
                function(r) { return r !== role })
            return
        }
        if (!wasDown) _enforcementDownRoles = _enforcementDownRoles.concat([role])
        if (_enforcementShownByRole[role] === status) return
        _enforcementShownByRole[role] = status
        if (!showNotifications) {
            console.log("tray enforcement notice: suppressed — notifications are off")
            return
        }
        var presence = guiPresence ? guiPresence.read() : { windowActive: false }
        if (presence.windowActive) {
            console.log("tray enforcement notice: suppressed — main window is active")
            return
        }
        var candidates = event.candidates || []
        var routine = status === "secondary-down" && role !== "primary"
        var title = ""
        var body = ""
        var suggestedPrimary = ""
        if (status === "adapter-choice-needed") {
            title = tr("notifications.enforcement.adapter-choice.title",
                "Choose which adapter to use")
            body = (Pure.enforcementAdapterChoiceBodyKey(candidates.length) === "notifications.enforcement.adapter-choice.body-one"
                    ? tr("notifications.enforcement.adapter-choice.body-one",
                        "The saved adapter is not up, but another adapter of the same kind is: {list}. If your VPN now uses that one, choose it; until then your rules are not being applied.")
                    : tr("notifications.enforcement.adapter-choice.body",
                        "Several adapters answer to the saved name, so your rules are not being applied. Pick the one to use: {list}"))
                .replace("{list}", Pure.displayTextList(candidates).join(", "))
        } else if (status === "adapter-gone") {
            // A vendor that replaced its adapter outright, a driver that no
            // longer starts, a connection removed by hand. The cause differs,
            // the answer does not: nothing here answers to the saved name, so
            // the choice goes back to the user.
            title = tr("notifications.enforcement.adapter-gone.title",
                "The saved connection is gone")
            body = candidates.length > 0
                ? tr("notifications.enforcement.adapter-gone.body",
                        "The connection your rules were set to use is no longer on this computer, so the rules are not being applied. Pick another one: {list}")
                    .replace("{list}", Pure.displayTextList(candidates).join(", "))
                : tr("notifications.enforcement.adapter-gone.body-empty",
                    "The connection your rules were set to use is no longer on this computer, and there is nothing to replace it with right now.")
        } else if (status === "adapter-failed") {
            // The device is still on the machine and its driver will not
            // start — usually a second VPN client that installed an older copy
            // of the same driver. Picking another connection works around it;
            // repairing the driver fixes it, and only the user can decide.
            title = tr("notifications.enforcement.adapter-failed.title",
                "The saved connection is broken")
            body = candidates.length > 0
                ? tr("notifications.enforcement.adapter-failed.body",
                        "The connection your rules use is still installed, but its driver will not start, so the rules are not being applied. Reinstall it, or pick another one: {list}")
                    .replace("{list}", Pure.displayTextList(candidates).join(", "))
                : tr("notifications.enforcement.adapter-failed.body-empty",
                    "The connection your rules use is still installed, but its driver will not start, and there is nothing to replace it with right now. Reinstalling it usually helps.")
        } else if (status === "no-primary-route") {
            title = tr("notifications.enforcement.no-primary.title",
                "Main connection is not set")
            body = tr("notifications.enforcement.no-primary.body",
                "Without a main connection there is nowhere to send traffic your rules do not route, so the rules are not being applied.")
        } else if (status === "primary-no-way-out") {
            title = tr("notifications.enforcement.primary-no-way-out.title",
                "The main connection has no way to the internet")
            body = tr("notifications.enforcement.primary-no-way-out.body",
                "The connection chosen as main has no gateway, so traffic your rules do not route is going out the way the system sends it instead. Choose the connection that actually reaches the internet as main.")
        } else if (status === "no-policy" && candidates.length > 0) {
            // The service names the one connection the route table points at;
            // a press here binds it, nothing else does.
            suggestedPrimary = String(candidates[0])
            title = tr("notifications.enforcement.no-policy.suggest-title",
                    "Confirm your main connection: {name}")
                .replace("{name}", Pure.displayText(suggestedPrimary))
            body = tr("notifications.enforcement.no-policy.suggest-body",
                "Your rules do not work until you confirm it. Rules for the additional connection wait until you choose one.")
        } else if (status === "no-policy") {
            title = tr("notifications.enforcement.no-policy.title",
                "Connections are not chosen yet")
            body = tr("notifications.enforcement.no-policy.body",
                "Your connections are not chosen yet, so your rules are not working. Choose the main and additional connections.")
        } else if (status === "secondary-down") {
            // The service reports which role went down; before this the primary
            // going down was announced as "the additional connection is not up".
            if (role === "primary") {
                title = tr("notifications.enforcement.primary-down.title",
                    "The main connection is not up")
                body = tr("notifications.enforcement.primary-down.body",
                    "Traffic that is not routed to the additional connection has nowhere to go until it comes back. Check the cable, the Wi-Fi, or pick another main connection.")
            } else {
                title = tr("notifications.enforcement.secondary-down.title",
                    "The additional connection is not up")
                var bodyKey = Pure.enforcementSecondaryDownBodyKey(tray._leakProtection)
                if (bodyKey === "notifications.enforcement.secondary-down.body-off")
                    body = tr(bodyKey, "Sites your rules send there go over the main connection until it comes back: leak protection is off. Start the connection, or turn leak protection on to hold them instead.")
                else if (bodyKey === "notifications.enforcement.secondary-down.body-everything")
                    body = tr(bodyKey, "The internet waits until it comes back, except your local network and what your rules send over the main connection — that is the protection doing its job, not a fault. Start the connection.")
                else
                    body = tr(bodyKey, "Everything your rules send there is being held until it comes back — that is the protection doing its job, not a fault. Start the connection, or move those rules to the main one.")
            }
        } else if (status === "adapters-unreadable") {
            title = tr("notifications.enforcement.adapters-unreadable.title",
                "Cannot read the list of connections")
            body = tr("notifications.enforcement.adapters-unreadable.body",
                "The service cannot enumerate network adapters right now, so your rules are not being applied. This usually clears itself; if it does not, restart the service.")
        } else {
            title = tr("notifications.enforcement.unknown.title",
                "Your rules are not being applied")
            body = tr("notifications.enforcement.unknown.body",
                "The service reported a state this version does not recognise. Open Connections to check the setup.")
        }
        // Keyed by role, not by "enforcement-status" alone: a missing primary
        // and a downed secondary are two questions, and the newer one must not
        // silently replace the older in the queue.
        var queueKind = "enforcement-status:" + role
        var openInterfaces = {
            label: tr("notifications.enforcement.action", "Open Connections"),
            actionId: "enforcement-open-interfaces",
            accent: true
        }
        var show = function() {
            tray._enforcementNoticeKind = queueKind
            tray._suggestedPrimaryName = suggestedPrimary
            _presentPrompt({
                titleText: title,
                bodyText: body,
                primaryAction: suggestedPrimary !== ""
                    ? { label: tr("action.confirm", "Confirm"),
                        actionId: "enforcement-confirm-primary", accent: true }
                    : openInterfaces,
                // Only a switched-off tunnel may be silenced; every other state
                // here is a fault the user has to fix.
                secondaryAction: suggestedPrimary !== ""
                    ? { label: tr("notifications.enforcement.no-policy.choose-other",
                            "Choose another"),
                        actionId: "enforcement-open-interfaces" }
                    : (routine ? tray._noticeMuteAction("secondary-down") : null),
                dismissActionId: "enforcement-dismiss",
                autoRetireMs: tray._enforcementNoticeMs
            })
        }
        if (!routine) {
            _presentOrQueue(queueKind, show)
            return
        }
        _offerNotice("secondary-down", queueKind, function() {
            // The mute list was read on the way here; the tunnel may be back.
            if (tray._enforcementShownByRole[role] !== status) {
                tray._scheduleDrain()
                return
            }
            show()
        })
    }

    /// "Confirm" on the suggested main connection: bind that row as main and
    /// leave every other field as the service holds it. When the name no longer
    /// picks exactly one row, the interfaces window takes the choice.
    function _confirmSuggestedPrimary(name) {
        if (!bridgeAvailable || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInterfacesGet !== "function"
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function"
                || typeof nrrNativeBridge.rpcRoutePolicyUpdate !== "function") {
            triggerAction("interfaces-routes")
            return
        }
        var rowsCorr = nrrNativeBridge.rpcSnapshotInterfacesGet()
        rpc.registerRpcCallback(rowsCorr, function(ok, payload) {
            var binding = ok
                ? Pure.suggestedPrimaryBinding((payload && payload.rows) || [], name) : null
            if (binding === null) {
                console.log("tray primary suggestion: no single row answers to it; choosing in the window")
                tray.triggerAction("interfaces-routes")
                return
            }
            var readCorr = nrrNativeBridge.rpcSnapshotInitialGet()
            tray.rpc.registerRpcCallback(readCorr, function(ok2, snapshot, code2, msg2) {
                if (!ok2) {
                    console.warn("tray primary suggestion: policy read failed:", code2, msg2)
                    tray.triggerAction("interfaces-routes")
                    return
                }
                var cur = (snapshot && (snapshot["route-policy"] || snapshot.routePolicy)) || {}
                var req = tray._buildFullRoutePolicyReq(cur)
                req.primary = binding
                req["apply-only"] = ["primary"]
                var writeCorr = nrrNativeBridge.rpcRoutePolicyUpdate(req)
                tray.rpc.registerRpcCallback(writeCorr, function(ok3, p3, code3, msg3) {
                    if (!ok3) {
                        console.warn("tray primary suggestion: write failed:", code3, msg3)
                        tray.triggerAction("interfaces-routes")
                        return
                    }
                    tray._recordIntent({ "namespace": "route-policy",
                                         "merge": { "primary": binding } })
                })
            })
        })
    }

    /// Second step of "To additional route": the action changes routing, so it
    /// gets its own yes/no instead of firing straight off the first click —
    /// same two-step shape as `_confirmAutoRulesAlways`.
    function _confirmBlockNoticeRoute() {
        var targets = _blockNoticeRouteTargets
        var hideBlockNoticeAddresses = effectiveHideBlockNoticeAddresses
        // Nothing checked is an answer too: the list stays open rather than
        // asking to confirm a change that would write nothing.
        if (targets.length === 0) {
            console.log("tray block-notice: route pressed with nothing checked")
            return
        }
        _presentPrompt({
            titleText: targets.length === 1
                ? tr("tray.block-notice.route-confirm.title",
                    "Send {name} through the additional connection (e.g. VPN)?")
                    .replace("{name}", hideBlockNoticeAddresses
                        ? tr("notifications.block-notice.destination-hidden", "a hidden destination")
                        : Pure.displayText(targets[0]))
                : tr("tray.block-notice.route-confirm.title-many",
                    "Send {count} addresses through the additional connection (e.g. VPN)?")
                    .replace("{count}", String(targets.length)),
            bodyText: tr("tray.block-notice.route-confirm.body",
                "Adds a rule that sends this address over the additional connection from now on. You can undo it later in Rules."),
            primaryAction: {
                label: tr("action.confirm", "Confirm"),
                actionId: "block-notice-route-confirm",
                accent: true
            },
            dismissAction: {
                label: tr("action.cancel", "Cancel"),
                actionId: "block-notice-route-cancel"
            },
            dismissActionId: "block-notice-route-cancel",
            autoRetireMs: _promptAutoRetireMs
        })
    }

    function _sendBlockNoticeRouteToSecondary(destination) {
        if (!blockNoticesSupported) return
        if (!bridgeAvailable || !rpc
                || typeof rpc.rpcBlockNoticeRouteToSecondary !== "function") return
        var corr = rpc.rpcBlockNoticeRouteToSecondary({ "destination": destination })
        rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (!ok) console.warn("block-notice route-to-secondary failed:", code, msg)
        })
    }

    function _showBlockNoticeSnoozeChoice() {
        _presentPrompt({
            titleText: tr("tray.block-notice.snooze.title", "Snooze this notice"),
            bodyText: _blockNoticeHosts().length > 1
                ? tr("tray.block-notice.snooze.body-many",
                    "Stop asking about these {count} addresses for a while.")
                    .replace("{count}", String(_blockNoticeHosts().length))
                : tr("tray.block-notice.snooze.body",
                    "Stop asking about {name} for a while.")
                    .replace("{name}", _blockNoticeDestinationText()),
            primaryAction: {
                label: tr("tray.block-notice.snooze.for-15-minutes", "15 minutes"),
                actionId: "block-notice-snooze-15m"
            },
            secondaryAction: {
                label: tr("tray.block-notice.snooze.for-1-hour", "1 hour"),
                actionId: "block-notice-snooze-1h"
            },
            tertiaryAction: {
                label: tr("tray.block-notice.snooze.for-8-hours", "8 hours"),
                actionId: "block-notice-snooze-8h"
            },
            // Wall-clock deadlines on the service: no option can promise
            // "until restart", there is no restart event to expire one against.
            extraActions: [{
                label: tr("label.duration.for-a-day", "For a day"),
                actionId: "block-notice-snooze-day"
            }, {
                label: tr("label.duration.for-7-days", "For 7 days"),
                actionId: "block-notice-snooze-7d"
            }, {
                label: tr("label.duration.for-30-days", "For 30 days"),
                actionId: "block-notice-snooze-30d"
            }],
            // Closing this chooser is not an answer: it must not pick a length.
            dismissActionId: "block-notice-snooze-cancel",
            autoRetireMs: _promptAutoRetireMs
        })
    }

    function _applyBlockNoticeSnooze(action) {
        var ms = 0
        switch (action) {
            case "block-notice-snooze-15m": ms = 15 * 60 * 1000; break
            case "block-notice-snooze-1h": ms = 60 * 60 * 1000; break
            case "block-notice-snooze-8h": ms = 8 * 60 * 60 * 1000; break
            case "block-notice-snooze-day": ms = 24 * 60 * 60 * 1000; break
            case "block-notice-snooze-7d": ms = 7 * 24 * 60 * 60 * 1000; break
            case "block-notice-snooze-30d": ms = 30 * 24 * 60 * 60 * 1000; break
            default: return
        }
        var until = Date.now() + ms
        var hosts = _blockNoticeHosts()
        for (var i = 0; i < hosts.length; i += 1) {
            _setBlockNoticeMute({ "kind": "host", "host": hosts[i] }, until)
        }
    }

    /// A button label carries the real name so "this app" is never a question
    /// the user has to answer from memory — but a full FQDN or a long
    /// executable name would push the footer into extra rows, so it is cut.
    function _blockNoticeMuteName(text) {
        var name = Pure.displayText(text)
        return name.length > 28 ? name.slice(0, 27) + "…" : name
    }

    function _showBlockNoticeMuteChoice() {
        var hosts = _blockNoticeHosts()
        var slots = [{
            label: hosts.length > 1
                ? tr("tray.block-notice.mute.these-hosts", "Only these {count} addresses")
                    .replace("{count}", String(hosts.length))
                : tr("tray.block-notice.mute.this-host", "Only {name}")
                    .replace("{name}", _blockNoticeMuteName(_blockNoticeDestinationText())),
            actionId: "block-notice-mute-host",
            accent: true
        }]
        // "This program" only makes sense when the notice actually named one —
        // an unattributed connection has nothing for that scope to cover.
        var apps = _blockNoticeApps()
        if (apps.length > 0) {
            slots.push({
                label: apps.length > 1
                    ? tr("tray.block-notice.mute.these-apps", "All from these {count} programs")
                        .replace("{count}", String(apps.length))
                    : tr("tray.block-notice.mute.this-app", "All from {name}")
                        .replace("{name}", _blockNoticeMuteName(apps[0])),
                actionId: "block-notice-mute-app"
            })
        }
        // Silencing the CAUSE is the wish a host or an app cannot express:
        // "tell me when a rule blocks something, but not every tunnel outage".
        if (_blockNoticeReason !== "") {
            slots.push({
                label: tr("tray.block-notice.mute.this-reason", "All \"{name}\"")
                    .replace("{name}", _blockNoticeMuteReasonLabel(_blockNoticeReason)),
                actionId: "block-notice-mute-reason"
            })
        }
        slots.push({
            label: tr("tray.block-notice.mute.all", "All blocks: any host, any app"),
            actionId: "block-notice-mute-all"
        })
        _presentPrompt({
            titleText: tr("tray.block-notice.mute.title", "What should stop appearing?"),
            bodyText: tr("tray.mute.lift-hint",
                "Mutes can be lifted later in Settings, Notifications."),
            primaryAction: slots[0] || null,
            secondaryAction: slots[1] || null,
            tertiaryAction: slots[2] || null,
            // The fourth slot: this chooser can carry host, app, reason and
            // all at once, and the X/Esc path stays a separate id below.
            dismissAction: slots[3] || null,
            dismissActionId: "block-notice-mute-cancel",
            autoRetireMs: _promptAutoRetireMs
        })
    }

    /// Short name of a block reason, shared with the mute list in Settings.
    function _blockNoticeMuteReasonLabel(reason) {
        switch (reason) {
            case "route-unavailable":
                return tr("block-reason.route-unavailable", "Connection outages")
            case "blocked-by-rule":
                return tr("block-reason.blocked-by-rule", "Denied by rules")
            case "ipv6-blocked":
                return tr("block-reason.ipv6-blocked", "IPv6 blocks")
            case "dns-lockdown":
                return tr("block-reason.dns-lockdown", "Connections blocked by DNS protection")
            case "unattributed":
                return tr("block-reason.unattributed", "Blocks without an identified filter")
            default:
                return tr("block-reason.any", "Blocks of this kind")
        }
    }

    function _applyBlockNoticeMute(action) {
        switch (action) {
            case "block-notice-mute-host":
                var hosts = _blockNoticeHosts()
                for (var h = 0; h < hosts.length; h += 1) {
                    _setBlockNoticeMute({ "kind": "host", "host": hosts[h] }, undefined)
                }
                break
            case "block-notice-mute-app":
                var apps = _blockNoticeApps()
                for (var a = 0; a < apps.length; a += 1) {
                    _setBlockNoticeMute({ "kind": "app", "app": apps[a] }, undefined)
                }
                break
            case "block-notice-mute-reason":
                if (_blockNoticeReason === "") return
                _setBlockNoticeMute(
                    { "kind": "reason", "reason": _blockNoticeReason }, undefined)
                break
            case "block-notice-mute-all":
                _setBlockNoticeMute({ "kind": "all" }, undefined)
                break
            default:
                break
        }
    }

    /// `untilUnixMs` absent (`undefined`) means "until removed" on the wire —
    /// the field is `Option<u64>` and `skip_serializing_if` on the Rust side,
    /// so leaving it off the request is how an indefinite mute is spelled.
    function _setBlockNoticeMute(scope, untilUnixMs) {
        if (!blockNoticesSupported) return
        if (!bridgeAvailable || !rpc
                || typeof rpc.rpcBlockNoticeMutesSet !== "function") return
        var req = { "scope": scope }
        if (untilUnixMs !== undefined) req["until-unix-ms"] = untilUnixMs
        var corr = rpc.rpcBlockNoticeMutesSet(req)
        rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (!ok) {
                console.warn("block-notice mute set failed:", code, msg)
                return
            }
            tray._recordIntent({ "namespace": "notice-mutes",
                                 "value": (payload && payload.mutes) || [] })
        })
    }

    /// A decision the OTHER surface recorded. Anything on screen for that id is
    /// moot now, so it comes down without counting as a second answer.
    function _onNoticeDecidedElsewhere(noticeId) {
        if (!promptWindow || !promptWindow.visible) return
        var id = String(noticeId || "")
        var mine = (id !== "" && id === _activeNoticeId)
        if (!mine) {
            for (var i = 0; i < _autoRuleActiveIds.length; i += 1) {
                if (id === _autoRuleNoticeId(_autoRuleActiveIds[i])) { mine = true; break }
            }
        }
        if (!mine) return
        promptWindow.retire()
        _activeNoticeId = ""
        _autoRuleActiveIds = []
    }

    /// Single dispatch for every prompt-window answer. Closing the window or
    /// pressing Esc arrives here as the dismiss action id.
    function _onPromptAction(actionId, selectedIndexes) {
        var action = String(actionId)
        if (action.indexOf("site-not-opening-") === 0) {
            _onSiteNoticeAction(action)
            _scheduleDrain()
            return
        }
        if (action === "leak-protection-confirm" || action === "leak-protection-cancel") {
            var level = _leakConfirmLevel
            _leakConfirmLevel = ""
            if (action === "leak-protection-confirm" && level !== "") _setLeakProtection(level, true)
            _scheduleDrain()
            return
        }
        // "Details" expands the evidence under each row and leaves the notice
        // standing — looking at something must not throw away the answer in
        // progress. Nothing is recorded, nothing is cleared. It used to open
        // the Rules screen instead, which had nothing to show: the candidates
        // are not rules yet, so the window landed on an unrelated table.
        if (action === "auto-rules-details") {
            promptWindow.detailsExpanded = !promptWindow.detailsExpanded
            return
        }
        if (action === "verify-verdicts-move" || action === "verify-verdicts-later"
                || action === "verify-verdicts-close") {
            _verifyVerdictOnScreen = false
            var shownIds = _verifyVerdictOnScreenIds
            _verifyVerdictOnScreenIds = []
            if (action === "verify-verdicts-move") {
                _moveVerifyVerdicts(shownIds)
            } else if (action === "verify-verdicts-later") {
                verifyVerdicts.dismiss(function(ok, code) {
                    if (!ok) console.log("tray verify-verdicts: dismiss failed:", code)
                }, shownIds)
            }
            _scheduleDrain()
            return
        }
        // "Don't show…" answers the notice on screen the way closing it would,
        // then asks for how long.
        if (action.indexOf("notice-mute:") === 0) {
            if (_activeNoticeId !== "") noticeLedger.recordAll([_activeNoticeId])
            _activeNoticeId = ""
            _rulesDriftNoticeId = ""
            _enforcementNoticeKind = ""
            _showNoticeMuteChoice(action.substring("notice-mute:".length),
                promptWindow.titleText)
            return
        }
        if (action === "notice-mute-1d" || action === "notice-mute-7d"
                || action === "notice-mute-30d" || action === "notice-mute-forever") {
            _applyNoticeMute(action.substring("notice-mute-".length))
            _scheduleDrain()
            return
        }
        if (action === "notice-mute-cancel") {
            _noticeMuteKind = ""
            _scheduleDrain()
            return
        }
        if (action.indexOf("suggestions-silence-") === 0) {
            _onSuggestionsSilenceChoice(action)
            return
        }
        if (action.indexOf("pause-term-") === 0) {
            _onPauseTermChoice(action)
            return
        }
        // Block-notice actions swap the SAME window through a chain of
        // sub-screens (route confirm, snooze choice, mute choice) rather than
        // reusing the auto-rule id machinery below, which answers a different
        // question (a list of candidates) entirely.
        if (action === "block-notice-route") {
            // The checkboxes exist only while the list is on screen, and the
            // confirm screen replaces it — so what was checked is taken now.
            _blockNoticeRouteTargets = _blockNoticeCheckedHosts(selectedIndexes)
            _confirmBlockNoticeRoute()
            return
        }
        if (action === "block-notice-details") {
            promptWindow.detailsExpanded = !promptWindow.detailsExpanded
            // Redrawn in place so the button names what it does next.
            _renderBlockNotice(true, [])
            return
        }
        if (action === "block-notice-open-routes"
                || action === "enforcement-open-interfaces") {
            _enforcementNoticeKind = ""
            triggerAction("interfaces-routes")
            if (action === "block-notice-open-routes" && _blockNoticeListIsCurrent()) {
                _quietShownBlockNotices()
                _blockNoticeAnswered()
                return
            }
            _scheduleDrain()
            return
        }
        if (action === "block-notice-outage-list"
                || action === "enforcement-restored-outage-list") {
            _openOutageList()
            if (action === "block-notice-outage-list" && _blockNoticeListIsCurrent()) {
                _quietShownBlockNotices()
                _blockNoticeAnswered()
                return
            }
            _scheduleDrain()
            return
        }
        if (action === "block-notice-open-settings") {
            // The local-networks notice borrows this id; only the block list
            // has a switch to point at and blocks to quiet.
            if (_blockNoticeListIsCurrent()) {
                _openBlockNoticeSettings()
                _quietShownBlockNotices()
                _blockNoticeAnswered()
                return
            }
            triggerAction("settings")
            _scheduleDrain()
            return
        }
        if (action === "enforcement-dismiss") {
            _enforcementNoticeKind = ""
            _scheduleDrain()
            return
        }
        if (action === "enforcement-confirm-primary") {
            _enforcementNoticeKind = ""
            _confirmSuggestedPrimary(_suggestedPrimaryName)
            _scheduleDrain()
            return
        }
        if (action === "rule-duplicates-open-rules") {
            triggerAction("rules")
            _scheduleDrain()
            return
        }
        if (action === "service-lost-start") {
            if (typeof nrrServiceController !== "undefined" && nrrServiceController)
                nrrServiceController.startService()
            _scheduleDrain()
            return
        }
        if (action === "service-lost-dismiss") {
            _scheduleDrain()
            return
        }
        if (action === "service-lost-restore") {
            if (typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                    && typeof nrrNativeBridge.openMainGuiFocused === "function")
                nrrNativeBridge.openMainGuiFocused("settings", "restore-network", "{}")
            else
                triggerAction("settings")
            _scheduleDrain()
            return
        }
        if (action === "rules-book-open-diagnostics") {
            triggerAction("diagnostics")
            _scheduleDrain()
            return
        }
        if (action === "system-dns-open-restore-network") {
            if (typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                    && typeof nrrNativeBridge.openMainGuiFocused === "function")
                nrrNativeBridge.openMainGuiFocused("settings", "restore-network", "{}")
            else
                triggerAction("settings")
            _scheduleDrain()
            return
        }
        if (action === "forwarded-traffic-open-settings") {
            if (typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                    && typeof nrrNativeBridge.openMainGuiFocused === "function")
                nrrNativeBridge.openMainGuiFocused("settings", "forwarded-traffic", "{}")
            else
                triggerAction("settings")
            _scheduleDrain()
            return
        }
        if (action === "vpn-client-trust-open-window") {
            triggerAction("open-main-window")
            _scheduleDrain()
            return
        }
        if (action === "protection-coverage-open-settings") {
            triggerAction("settings")
            _scheduleDrain()
            return
        }
        if (action === "auto-rules-reload-dismiss" || action === "tray-add-rule-dismiss") {
            _addRuleUndo = null
            _scheduleDrain()
            return
        }
        if (action === "tray-add-rule-undo") {
            _undoAddRule()
            _scheduleDrain()
            return
        }
        if (action === "tray-add-rule-open-rules") {
            _addRuleUndo = null
            triggerAction("rules")
            _scheduleDrain()
            return
        }
        if (action === "external-address-auto-on") {
            _turnOnExternalAddressCheck()
            _scheduleDrain()
            return
        }
        if (action === "vpn-client-offer-use" || action === "vpn-client-offer-choose"
                || action === "vpn-client-offer-later" || action === "vpn-client-offer-close") {
            var vpnOffer = _vpnClientOffer
            _vpnClientOffer = null
            // Closing the window answers nothing; the three buttons do.
            if (vpnOffer && action !== "vpn-client-offer-close") noticeLedger.record(vpnOffer.id)
            if (action === "vpn-client-offer-use") _useVpnClientOffer(vpnOffer)
            else if (action === "vpn-client-offer-choose") _openVpnClientPicker()
            _scheduleDrain()
            return
        }
        if (action === "enforcement-restored-dismiss"
                || action === "external-address-dismiss"
                || action === "auto-rules-mode-failed-dismiss"
                || action === "leak-protection-failed-dismiss"
                || action === "pause-failed-dismiss") {
            _scheduleDrain()
            return
        }
        if (action === "settings-lost-restore") {
            _restoreSettings()
            _scheduleDrain()
            return
        }
        if (action === "settings-lost-dismiss" || action === "settings-restored-dismiss") {
            _scheduleDrain()
            return
        }
        if (action === "block-notice-route-confirm") {
            var targets = _blockNoticeRouteTargets
            _blockNoticeRouteTargets = []
            for (var t = 0; t < targets.length; t += 1) {
                _sendBlockNoticeRouteToSecondary(targets[t])
            }
            _blockNoticeAnswered()
            return
        }
        if (action === "block-notice-route-cancel") {
            _blockNoticeRouteTargets = []
            _quietShownBlockNotices()
            _blockNoticeAnswered()
            return
        }
        if (action === "block-notice-snooze") {
            _showBlockNoticeSnoozeChoice()
            return
        }
        if (action === "block-notice-snooze-15m" || action === "block-notice-snooze-1h"
                || action === "block-notice-snooze-8h"
                || action === "block-notice-snooze-day"
                || action === "block-notice-snooze-7d"
                || action === "block-notice-snooze-30d") {
            _applyBlockNoticeSnooze(action)
            _blockNoticeAnswered()
            return
        }
        if (action === "block-notice-snooze-cancel") {
            _quietShownBlockNotices()
            _blockNoticeAnswered()
            return
        }
        if (action === "block-notice-mute") {
            _showBlockNoticeMuteChoice()
            return
        }
        if (action === "block-notice-mute-host" || action === "block-notice-mute-app"
                || action === "block-notice-mute-reason"
                || action === "block-notice-mute-all") {
            _applyBlockNoticeMute(action)
            _blockNoticeAnswered()
            return
        }
        if (action === "block-notice-mute-cancel") {
            _quietShownBlockNotices()
            _blockNoticeAnswered()
            return
        }
        if (action === "block-notice-dismiss") {
            // The toast's own close box — no mute on the service, only the
            // tray's hour of quiet for what was on screen.
            _quietShownBlockNotices()
            _blockNoticeAnswered()
            return
        }
        // Switching to automatic mode needs its own confirmation: swap the
        // window to the confirm screen and leave `_autoRuleActiveIds` alone
        // so a cancel can still fall through to the original notice.
        if (action === "auto-rules-always") {
            _confirmAutoRulesAlways(_pickIds(_autoRuleActiveIds, selectedIndexes))
            return
        }
        if (action === "auto-rules-mode-confirm") {
            var confirmedIds = _autoRulesModePendingIds
            var confirmedSites = confirmedIds.map(function(id) {
                return String(tray._autoRuleSiteById[id] || "")
            }).filter(function(host) { return host !== "" })
            _autoRulesModePendingIds = []
            _autoRuleActiveIds = []
            _activeNoticeId = ""
            _autoRuleSiteById = ({})
            _autoRulesApplyAutomatically(confirmedIds, confirmedSites)
            _scheduleDrain()
            return
        }
        if (action === "auto-rules-mode-cancel") {
            // A cancelled confirmation gets the same pause as "not now".
            _snoozeCandidates(_autoRuleActiveIds)
            _autoRulesModePendingIds = []
            _autoRuleActiveIds = []
            _activeNoticeId = ""
            _scheduleDrain()
            return
        }
        var ids = _autoRuleActiveIds
        var declineConsent = _autoRuleDeclineIds
        _autoRuleDeclineIds = []
        _autoRuleReviewSerial = -1
        var picked = _pickIds(ids, selectedIndexes)
        var hostsById = _autoRuleSiteById
        var pickedSites = picked.map(function(id) {
            return String(hostsById[id] || "")
        }).filter(function(host) { return host !== "" })
        _autoRuleActiveIds = []
        _autoRuleSiteById = ({})
        // Closing pauses only the shown rows; it never refuses them.
        if (action === "auto-rules-later") {
            _activeNoticeId = ""
            _siteHostsOnScreen = []
            _snoozeCandidates(ids)
            _scheduleDrain()
            return
        }
        // Unchecked rows are refused through the service, like an explicit refusal.
        var declined = []
        if (action === "auto-rules-accept") {
            for (var d = 0; d < ids.length; d += 1) {
                if (declineConsent.indexOf(ids[d]) >= 0 && picked.indexOf(ids[d]) < 0)
                    declined.push(ids[d])
            }
        }
        var answered = _activeNoticeId !== "" ? [_activeNoticeId] : []
        _activeNoticeId = ""
        _siteHostsOnScreen = []
        if (action !== "auto-rules-accept" && action !== "auto-rules-dismiss")
            noticeLedger.recordAll(answered)
        switch (action) {
            case "auto-rules-accept":
                _autoRulesAccept(picked, pickedSites)
                if (declined.length > 0) {
                    var declinedSites = declined.map(function(id) {
                        return String(hostsById[id] || "")
                    }).filter(function(host) { return host !== "" })
                    _autoRulesDismiss(declined, declinedSites)
                }
                break
            case "auto-rules-dismiss":
                _autoRulesDismiss(picked, pickedSites)
                break
            case "rules-drift-apply":
                // The window owns review, elevation and activation.
                _rulesDriftNoticeId = ""
                triggerAction("rules-drift-apply")
                break
            case "rules-drift-open":
                // Carry the intent so the window re-measures and shows the difference.
                _rulesDriftNoticeId = ""
                triggerAction("rules-drift-compare")
                break
            case "rules-drift-dismiss":
                _rulesDriftNoticeId = ""
                break
            default:
                break
        }
        // The window is free again — whatever was held back gets its turn.
        _scheduleDrain()
    }

    /// The ids the checked rows stand for. An empty selection is not "all" —
    /// the user unticked everything, and the answer must cover nothing.
    function _pickIds(ids, selectedIndexes) {
        if (!ids || ids.length === 0) return []
        if (!selectedIndexes) return ids.slice()
        var out = []
        for (var i = 0; i < selectedIndexes.length; i += 1) {
            var idx = Number(selectedIndexes[i])
            if (idx >= 0 && idx < ids.length) out.push(ids[idx])
        }
        return out
    }

    function _autoRulesAccept(ids, sites) {
        if (!ids || ids.length === 0) return
        if (!rpc || typeof rpc.rpcAutoRuleCandidatesAccept !== "function") return
        var corr = rpc.rpcAutoRuleCandidatesAccept({ "ids": ids })
        if (!corr) return
        rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
            if (!ok) {
                console.warn("auto-rule accept failed:", code, msg)
                return
            }
            if (p && Number(p.applied || 0) === ids.length && Number(p.unknown || 0) === 0) {
                noticeLedger.recordAll(ids.map(function(id) { return tray._autoRuleNoticeId(id) })
                    .concat((sites || []).map(tray._siteAnsweredId)))
            }
            tray._notePendingCount(p)
            if (p && p["anchor-skipped"] === true) tray._noteReloadAfterAccept()
        })
    }

    function _autoRulesDismiss(ids, sites) {
        if (!ids || ids.length === 0) return
        if (!rpc || typeof rpc.rpcAutoRuleCandidatesDismiss !== "function") return
        var corr = rpc.rpcAutoRuleCandidatesDismiss({ "ids": ids })
        if (!corr) return
        rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
            if (!ok) {
                console.warn("auto-rule dismiss failed:", code, msg)
                return
            }
            if (p && Number(p.applied || 0) === ids.length && Number(p.unknown || 0) === 0)
                noticeLedger.recordAll((sites || []).map(tray._siteAnsweredId))
            tray._notePendingCount(p)
        })
    }

    /// Keep the menu's count honest after an answer — the reply says what is
    /// left, so the row does not advertise addresses that are already rules.
    function _notePendingCount(payload) {
        if (!payload) return
        var left = payload.pending
        if (left === undefined) left = payload["pending"]
        if (left !== undefined) _autoRulePendingCount = Number(left)
    }

    /// Full-payload builder for `route.policy.update`. There is no sparse
    /// update: any field left out of the request falls back to a serde default
    /// on the service and silently resets whatever the user had configured.
    /// The tray runs in its own process, so it shares the field declaration
    /// with the main window through `lib/pure.js` rather than re-listing it —
    /// the tray has no `routeBehaviorMode` mirror, so the `mode` fallback is
    /// the contract default.
    function _buildFullRoutePolicyReq(cur) {
        return Pure.buildFullRoutePolicyReq(cur, "")
    }

    /// Write the per-SID `auto-rules-mode`, leaving every other policy field as
    /// the service holds it (the update is a FULL write). `onWritten` runs only
    /// on success. A busy service gets the write again; a failure that stays is
    /// told to the user, since the menu click has no other answer.
    function _setAutoRulesMode(mode, onWritten, attemptsMade) {
        if (!bridgeAvailable
                || typeof nrrNativeBridge === "undefined" || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function"
                || typeof nrrNativeBridge.rpcRoutePolicyUpdate !== "function") {
            return
        }
        var attempt = Number(attemptsMade || 0)
        // A new click supersedes a repeat still waiting and any answer still due.
        if (attempt === 0) {
            tray._autoRulesModeRetryTimer.stop()
            tray._autoRulesModeGeneration += 1
        }
        var generation = tray._autoRulesModeGeneration
        var failed = function(stage, code, msg) {
            if (generation !== tray._autoRulesModeGeneration) return
            var delay = Pure.busyRetryDelayMs(code, attempt)
            if (delay >= 0) {
                console.log("auto-rule mode", stage, "got no answer in time; again in", delay, "ms")
                tray._autoRulesModeRetry = function() {
                    tray._setAutoRulesMode(mode, onWritten, attempt + 1)
                }
                tray._autoRulesModeRetryTimer.interval = delay
                tray._autoRulesModeRetryTimer.restart()
                return
            }
            console.warn("auto-rule mode", stage, "failed:", code, msg)
            tray._noteAutoRulesModeFailed(code)
        }
        var readCorr = nrrNativeBridge.rpcSnapshotInitialGet()
        if (!readCorr) { failed("read", "bridge-unavailable", ""); return }
        rpc.registerRpcCallback(readCorr, function(ok, p, code, msg) {
            if (!ok) { failed("read", code, msg); return }
            if (generation !== tray._autoRulesModeGeneration) return
            var cur = (p && (p["route-policy"] || p.routePolicy)) || {}
            var req = tray._buildFullRoutePolicyReq(cur)
            req["auto-rules-mode"] = String(mode)
            // The window may be writing other fields meanwhile; name ours.
            req["apply-only"] = ["auto-rules-mode"]
            var writeCorr = nrrNativeBridge.rpcRoutePolicyUpdate(req)
            if (!writeCorr) { failed("write", "bridge-unavailable", ""); return }
            tray.rpc.registerRpcCallback(writeCorr, function(ok2, p2, code2, msg2) {
                if (!ok2) { failed("write", code2, msg2); return }
                tray._autoRulesMode = String(mode)
                tray._recordIntent({ "namespace": "route-policy",
                                     "merge": { "auto-rules-mode": String(mode) } })
                if (typeof onWritten === "function") onWritten()
            })
        })
    }

    property var _autoRulesModeRetry: null
    property int _autoRulesModeGeneration: 0
    property Timer _autoRulesModeRetryTimer: Timer {
        repeat: false
        onTriggered: {
            var again = tray._autoRulesModeRetry
            tray._autoRulesModeRetry = null
            if (typeof again === "function") again()
        }
    }

    function _noteAutoRulesModeFailed(code) {
        var body = tray.tr("status.auto-rules-failed",
                "Could not update the auto-rules setting: ")
            + Pure.ipcErrorLabel(code, null, tray.tr)
        tray._presentOrQueue("auto-rules-mode-failed", function() {
            _presentPrompt({
                titleText: tray.tr("tray.auto-rules.title", "Addresses a site needs"),
                bodyText: body,
                dismissActionId: "auto-rules-mode-failed-dismiss",
                autoRetireMs: tray._infoNoticeMs
            })
        })
    }

    /// "Add automatically from now on": flip the mode, then accept the
    /// candidates already on screen so the user's click covers both the future
    /// and the present. Only reached after the user confirms
    /// `_confirmAutoRulesAlways` below — flipping to `auto` means the app
    /// starts writing rules unattended, which is worth a real yes/no.
    function _autoRulesApplyAutomatically(ids, sites) {
        _setAutoRulesMode("auto", function() { tray._autoRulesAccept(ids, sites) })
    }

    /// Second step of "Add automatically from now on": explain what `auto`
    /// mode means before switching to it. Reuses the same prompt window
    /// instead of closing it, so the tray never has two windows racing for
    /// the screen corner.
    function _confirmAutoRulesAlways(ids) {
        _autoRulesModePendingIds = ids
        _presentPrompt({
            titleText: tr("tray.auto-rules-mode-confirm.title",
                "Turn on “Apply automatically”?"),
            bodyText: tr("tray.auto-rules-mode-confirm.body",
                "From now on NetRuleRouter will add suggested addresses to your rules files by itself, without asking. You can undo this anytime in Settings → Routing behavior, by switching back to “Suggest only”."),
            primaryAction: {
                label: tr("tray.auto-rules-mode-confirm.confirm", "Turn on"),
                actionId: "auto-rules-mode-confirm",
                accent: true
            },
            dismissAction: {
                label: tr("action.cancel", "Cancel"),
                actionId: "auto-rules-mode-cancel"
            },
            dismissActionId: "auto-rules-mode-cancel",
            autoRetireMs: _promptAutoRetireMs
        })
    }

    // ── External addresses in the menu ───────────────────────────────────────
    //
    // "What does the outside world see me as" is a question the tray is the
    // natural place to answer — it is one glance, and until now the only way to
    // get it was to open the window and find the interfaces screen.

    property string _externalPrimary: ""
    property string _externalSecondary: ""
    property bool _externalProbeBusy: false
    /// When the shown address came from the sidecar cache rather than from a
    /// live answer, this is when it was observed. A stopped service is exactly
    /// when the question gets asked, and answering it with silence taught
    /// nothing; answering it with a stale number and no date would be worse.
    property real _externalPrimaryCachedAtMs: 0
    property real _externalSecondaryCachedAtMs: 0

    /// Last known addresses per ROUTE, written by the main window from live
    /// answers. Read once at start-up and again whenever a live refresh comes
    /// back empty — a live value always wins and clears the "last known" mark.
    function _loadExternalAddressCache() {
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.rpcSidecarExternalIpReadAll !== "function"
                || !rpc || typeof rpc.registerRpcCallback !== "function") {
            return
        }
        var corr = nrrNativeBridge.rpcSidecarExternalIpReadAll()
        rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (!ok) {
                console.log("tray external-ip cache read failed:", code, msg)
                return
            }
            var entries = (payload && payload.entries) || {}
            var take = function(role) {
                var e = entries[Pure.externalIpRoleCacheKey(role)] || {}
                return {
                    ip: String(e["external-ip"] || ""),
                    at: Number(e["observed-at-ms"] || 0)
                }
            }
            var primary = take("primary")
            if (tray._externalPrimary === "" && primary.ip !== "") {
                tray._externalPrimary = primary.ip
                tray._externalPrimaryCachedAtMs = primary.at
            }
            var secondary = take("secondary")
            if (tray._externalSecondary === "" && secondary.ip !== ""
                    && !tray._secondaryExternalWithdrawn) {
                tray._externalSecondary = secondary.ip
                tray._externalSecondaryCachedAtMs = secondary.at
            }
        })
    }

    /// One row per link, each naming its route in full. Both addresses on one
    /// row fitted only because the roles were abbreviated to "main"/"add.",
    /// which read as noise in front of a number; two named rows are no wider
    /// than that pair was.
    function _externalRouteLine(routeLabel, address, cachedAtMs) {
        var line = routeLabel + ": " + address
        if (cachedAtMs > 0) {
            line += " · " + tr("tray.external.last-known", "last known {when}")
                .replace("{when}", Pure.formatLastKnownTimestamp(cachedAtMs, Date.now()))
        }
        return line
    }

    /// Shown while neither address is known — the row still has to say what a
    /// click on it would do.
    function _externalUnknownLine() {
        return tr("tray.external.label", "External IP") + ": "
            + (_externalProbeBusy
                ? tr("tray.external.checking", "checking…")
                : tr("tray.external.unknown", "check"))
    }

    /// A menu is as wide as its widest row, and the status is a sentence. The
    /// full text stays in the icon tooltip, which is where a user looks for the
    /// long answer anyway.
    readonly property int _menuRowMaxChars: 34
    function _elideForMenu(text) {
        var t = String(text || "")
        if (t.length <= _menuRowMaxChars) return t
        return t.substring(0, _menuRowMaxChars - 1).replace(/[\s—·-]+$/, "") + "…"
    }

    /// The status header as at most two menu rows: a native menu row cannot
    /// wrap, and eliding the sentence cut off exactly the part that mattered.
    /// Splits at " — " when both halves fit, otherwise on a word boundary.
    function _menuHeaderLines(text) {
        var t = String(text || "").replace(/\s+/g, " ").trim()
        if (t.length <= _menuRowMaxChars) return [t]
        var dash = t.indexOf(" — ")
        if (dash > 0) {
            var head = t.substring(0, dash)
            var rest = t.substring(dash + 3)
            rest = rest.charAt(0).toUpperCase() + rest.substring(1)
            if (head.length <= _menuRowMaxChars && rest.length <= _menuRowMaxChars)
                return [head, rest]
        }
        var cut = t.lastIndexOf(" ", _menuRowMaxChars)
        if (cut <= 0) cut = _menuRowMaxChars
        return [t.substring(0, cut).trim(), _elideForMenu(t.substring(cut).trim())]
    }
    /// Computed once per status change, so both header rows split the same text.
    readonly property var _menuHeader: _menuHeaderLines(statusLine)

    /// Copy whatever is known, both lines when both are.
    function _takeExternalAddresses() {
        var known = []
        if (_externalPrimary !== "") known.push(_externalPrimary)
        if (_externalSecondary !== "") known.push(_externalSecondary)
        if (known.length === 0) {
            _probeExternalAddresses()
            return
        }
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge) return
        if (typeof nrrNativeBridge.copyToClipboard !== "function") return
        nrrNativeBridge.copyToClipboard(known.join("\n"))
    }

    /// The principal's `auto-rules-mode`. Read when the menu opens, because it
    /// decides whether silencing suggestions is even a thing that can be asked
    /// for: with `auto` nothing is ever suggested.
    property string _autoRulesMode: "suggest"

    /// Leak protection and the default route, as the service currently holds
    /// them. The window explains the levels; the tray only picks one.
    property string _leakProtection: "off"
    property string _routeMode: "prefer-primary"
    on_LeakProtectionChanged: _syncLeakMenu()
    on_RouteModeChanged: _syncLeakMenu()

    /// A triggered checkable item flips its own `checked`, which drops any
    /// binding; the three are therefore set from the held value every time.
    function _syncLeakMenu() {
        var level = Pure.coerceLeakProtection(_routeMode, _leakProtection)
        leakOffMenuItem.checked = level === "off"
        leakSitesMenuItem.checked = level === "sites"
        leakEverythingMenuItem.checked = level === "everything"
    }

    /// Everything the menu needs that is not already pushed to us. Cheap reads
    /// only, on an explicit menu open.
    function _refreshMenuState() {
        _suggestionsSilenced = Date.now() < _autoRuleSilencedUntilMs
        _refreshExternalAddresses()
        if (!bridgeAvailable || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function") {
            return
        }
        var corr = nrrNativeBridge.rpcSnapshotInitialGet()
        rpc.registerRpcCallback(corr, function(ok, payload) {
            if (!ok || !payload) return
            var policy = payload["route-policy"] || payload.routePolicy || {}
            var mode = String(policy["auto-rules-mode"] || "")
            if (mode !== "") tray._autoRulesMode = mode
            var standing = payload["enforcement-status"] || []
            for (var s = 0; s < standing.length; s += 1) {
                var report = standing[s] || {}
                if (Pure.secondaryLinkEnded(report.status, report.role))
                    tray._withdrawSecondaryExternal()
            }
            tray._routeMode = Pure.routePolicyEffective(policy, "mode")
            tray._leakProtection = Pure.routePolicyEffective(policy, "leak-protection")
            tray._readLinkPolicy(policy)
            tray._syncLeakMenu()
        })
    }

    /// The level picked in the menu, held while its confirmation is on screen.
    property string _leakConfirmLevel: ""

    /// Set leak protection, leaving every other field of the policy exactly
    /// as the service holds it: the update is a FULL write, so anything
    /// omitted would silently revert to a default. A level that must be
    /// confirmed first (`leakProtectionConfirmSlug`) is asked about, and only
    /// a yes (`confirmed`) writes it.
    ///
    /// A busy service gets the write again; a failure that stays is told to the
    /// user — the menu has closed and a reverted tick is all it would show.
    function _setLeakProtection(level, confirmed, attemptsMade) {
        if (!bridgeAvailable || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function"
                || typeof nrrNativeBridge.rpcRoutePolicyUpdate !== "function") {
            tray._syncLeakMenu()
            return
        }
        var attempt = Number(attemptsMade || 0)
        // A new click supersedes a repeat still waiting and any answer still due.
        if (attempt === 0) {
            tray._leakProtectionRetryTimer.stop()
            tray._leakProtectionGeneration += 1
        }
        var generation = tray._leakProtectionGeneration
        var failed = function(stage, code, msg) {
            if (generation !== tray._leakProtectionGeneration) return
            var delay = Pure.busyRetryDelayMs(code, attempt)
            if (delay >= 0) {
                console.log("tray leak protection", stage, "got no answer in time; again in", delay, "ms")
                tray._leakProtectionRetry = function() {
                    tray._setLeakProtection(level, confirmed, attempt + 1)
                }
                tray._leakProtectionRetryTimer.interval = delay
                tray._leakProtectionRetryTimer.restart()
                return
            }
            console.warn("tray leak protection", stage, "failed:", code, msg)
            tray._syncLeakMenu()
            tray._noteLeakProtectionFailed(code)
        }
        var readCorr = nrrNativeBridge.rpcSnapshotInitialGet()
        if (!readCorr) { failed("read", "bridge-unavailable", ""); return }
        rpc.registerRpcCallback(readCorr, function(ok, payload, code, msg) {
            if (!ok) { failed("read", code, msg); return }
            if (generation !== tray._leakProtectionGeneration) return
            var cur = (payload && (payload["route-policy"] || payload.routePolicy)) || {}
            if (confirmed === true
                    || typeof nrrNativeBridge.rpcSnapshotInterfacesGet !== "function") {
                tray._writeLeakProtection(cur, level, failed)
                return
            }
            var rowsCorr = nrrNativeBridge.rpcSnapshotInterfacesGet()
            rpc.registerRpcCallback(rowsCorr, function(rowsOk, rowsPayload) {
                if (generation !== tray._leakProtectionGeneration) return
                var rows = (rowsOk && rowsPayload && rowsPayload.rows) || []
                var i = Pure.boundWireRowIndex(rows, cur["secondary"] || null)
                var row = i >= 0 ? Pure.mapWireInterfaceRow(rows[i]) : null
                var mode = Pure.routePolicyEffective(cur, "mode")
                var why = Pure.leakProtectionConfirmSlug(
                    Pure.coerceLeakProtection(mode, Pure.routePolicyEffective(cur, "leak-protection")),
                    Pure.coerceLeakProtection(mode, level), row)
                if (why === "") {
                    tray._writeLeakProtection(cur, level, failed)
                    return
                }
                tray._syncLeakMenu()
                tray._confirmLeakProtection(level, why, row)
            })
        })
    }

    property var _leakProtectionRetry: null
    property int _leakProtectionGeneration: 0
    property Timer _leakProtectionRetryTimer: Timer {
        repeat: false
        onTriggered: {
            var again = tray._leakProtectionRetry
            tray._leakProtectionRetry = null
            if (typeof again === "function") again()
        }
    }

    function _noteLeakProtectionFailed(code) {
        var body = tray.tr("status.kill-switch-enabled-failed", "Could not update leak protection: ")
            + Pure.ipcErrorLabel(code, null, tray.tr)
        tray._presentOrQueue("leak-protection-failed", function() {
            _presentPrompt({
                titleText: tray.tr("settings.routing.kill-switch.title", "Leak protection"),
                bodyText: body,
                dismissActionId: "leak-protection-failed-dismiss",
                autoRetireMs: tray._infoNoticeMs
            })
        }, true)
    }

    /// The yes/no before a level that holds traffic, in the tray's own window:
    /// a native menu cannot carry a dialog. Same wording as the main window.
    function _confirmLeakProtection(level, why, row) {
        var holdsNow = why === "holds-now"
        var body = holdsNow
            ? tr("dialog.leak-holds-now.body",
                "With leak protection set to Everything, traffic is held right away: the internet stops until the additional connection returns.")
                + "\n" + tr("dialog.leak-holds-now.effect",
                    "Your local network and what your rules send over the main connection keep working.")
            : tr("dialog.unroutable-secondary.adapter-line", "Adapter: {name}")
                    .replace("{name}", Pure.adapterDisplayName(row || {}))
                + "\n" + tr("dialog.unroutable-secondary.body-kill-switch",
                    "It is currently chosen as your additional connection.")
                + " " + (Pure.unroutableInterfaceReasonSlug(row) === "virtual-host-only"
                    ? tr("dialog.unroutable-secondary.reason-virtual-host-only",
                        "It looks like a host-only virtual adapter (VirtualBox, VMware or Hyper-V internal) and it has no gateway, so it has no way out to the network.")
                    : tr("dialog.unroutable-secondary.reason-no-forwarding-path",
                        "It has no gateway and no route out, so there is nowhere for it to send traffic."))
                + "\n" + tr("dialog.unroutable-secondary.effect-kill-switch-arming",
                    "Once leak protection is on, those destinations are BLOCKED instead: the sites behind those rules stop loading.")
        _presentOrQueue("leak-protection-confirm", function() {
            tray._leakConfirmLevel = level
            _presentPrompt({
                titleText: holdsNow
                    ? tr("dialog.leak-holds-now.title", "The additional connection is not available")
                    : tr("dialog.unroutable-secondary.title", "This adapter cannot carry traffic out"),
                bodyText: body,
                primaryAction: {
                    label: tr("dialog.unroutable-secondary.confirm-kill-switch", "Turn it on anyway"),
                    actionId: "leak-protection-confirm",
                    accent: true
                },
                dismissAction: {
                    label: tr("action.cancel", "Cancel"),
                    actionId: "leak-protection-cancel"
                },
                autoRetireMs: tray._promptAutoRetireMs
            })
        }, true)
    }

    function _writeLeakProtection(cur, level, failed) {
        var req = tray._buildFullRoutePolicyReq(cur)
        req["leak-protection"] = Pure.coerceLeakProtection(req["mode"], level)
        req["apply-only"] = ["leak-protection"]
        var writeCorr = nrrNativeBridge.rpcRoutePolicyUpdate(req)
        if (!writeCorr) { failed("write", "bridge-unavailable", ""); return }
        tray.rpc.registerRpcCallback(writeCorr, function(ok, p, code, msg) {
            if (!ok) { failed("write", code, msg); return }
            tray._routeMode = String(req["mode"])
            tray._leakProtection = req["leak-protection"]
            tray._syncLeakMenu()
            tray._recordIntent({ "namespace": "route-policy",
                                 "merge": { "leak-protection": req["leak-protection"] } })
        })
    }

    /// Read the addresses the service already has. No probe: this runs whenever
    /// the menu opens, and a probe leaves the machine — that stays behind an
    /// explicit click.
    function _refreshExternalAddresses() {
        if (!bridgeAvailable || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInterfacesGet !== "function") {
            return
        }
        var corr = nrrNativeBridge.rpcSnapshotInterfacesGet()
        rpc.registerRpcCallback(corr, function(ok, payload) {
            if (ok) tray._applyExternalAddressRows(payload)
        })
    }

    /// Ask each adapter what it looks like from outside. User-initiated only.
    function _probeExternalAddresses() {
        if (_externalProbeBusy) return
        if (!bridgeAvailable || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcInterfacesRefresh !== "function") {
            return
        }
        _externalProbeBusy = true
        var corr = nrrNativeBridge.rpcInterfacesRefresh()
        rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            tray._externalProbeBusy = false
            if (!ok) {
                console.warn("tray external-address probe failed:", code, msg)
                return
            }
            tray._applyExternalAddressRows(payload, true)
        })
    }

    /// The service leaves `selected-role` empty, so which row is which route
    /// comes from the user's bindings, read fresh beside the rows. `fresh`:
    /// the rows answer a check made just now, not a remembered one.
    function _applyExternalAddressRows(payload, fresh) {
        var rows = (payload && payload.rows) || []
        if (!bridgeAvailable || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function") {
            _takeRouteExternalAddresses(rows, null, fresh === true)
            return
        }
        var corr = nrrNativeBridge.rpcSnapshotInitialGet()
        rpc.registerRpcCallback(corr, function(ok, snapshot) {
            var policy = ok && snapshot
                ? (snapshot["route-policy"] || snapshot.routePolicy || null) : null
            tray._takeRouteExternalAddresses(rows, policy, fresh === true)
        })
    }

    function _takeRouteExternalAddresses(rows, policy, fresh) {
        var addressOf = function(role) {
            var i = Pure.boundWireRowIndex(rows, policy ? policy[role] : null)
            if (i < 0) return ""
            var facts = (rows[i] || {})["observed-facts"] || {}
            return String(facts["external-ip"] || "")
        }
        var primary = addressOf("primary")
        var secondary = addressOf("secondary")
        if (primary !== "") {
            _externalPrimary = primary
            _externalPrimaryCachedAtMs = 0
        }
        // The push event is the fresher source for the additional link, so an
        // empty row must not erase what it told us.
        if (secondary !== "" && (fresh || !_secondaryExternalWithdrawn)) {
            _externalSecondary = secondary
            _externalSecondaryCachedAtMs = 0
            _secondaryExternalWithdrawn = false
        }
        // Nothing live for a route this time: fall back to what was last
        // known rather than showing an empty menu.
        if (primary === "" || secondary === "") _loadExternalAddressCache()
    }

    // ── Quiet period for suggestions ─────────────────────────────────────────

    /// Whether the quiet period is currently in force. A stored flag, not a
    /// `Date.now()` comparison inside a binding: bindings do not re-evaluate
    /// when time passes, so the menu would keep claiming silence long after it
    /// had expired. Refreshed whenever the menu opens.
    property bool _suggestionsSilenced: false

    /// The chooser took the place of an offer on screen; cancelling it brings
    /// the offer back rather than losing it until the next announcement.
    property bool _silenceChoiceReplacedOffer: false

    /// Silence suggestions for `hours` (0 = until the tray restarts). Distinct
    /// from refusing them: nothing is decided, the service keeps collecting,
    /// and the addresses are still there when the quiet period ends.
    function _silenceSuggestions(hours) {
        _autoRuleSilencedUntilMs = hours > 0
            ? Date.now() + hours * 3600000
            : Number.MAX_VALUE
        _suggestionsSilenced = true
        // An offer queued behind the chooser would otherwise show the moment
        // the quiet period was asked for.
        _noticeQueue = _noticeQueue.filter(function(n) { return n.kind !== "auto-rules" })
        if (promptWindow && promptWindow.visible
                && _autoRuleActiveIds.length > 0) {
            promptWindow.retire()
            _autoRuleActiveIds = []
        }
    }

    function _resumeSuggestions() {
        _autoRuleSilencedUntilMs = 0
        _autoRuleSnoozedIds = ({})
        _suggestionsSilenced = false
    }

    /// An offer on screen is what the user wants quiet, so the chooser replaces
    /// it in place; anything else on screen keeps its turn.
    function _showSuggestionsSilenceChoice() {
        var show = function() {
            _presentPrompt({
                titleText: tr("tray.suggestions.silence", "Do not suggest addresses"),
                bodyText: tr("tray.suggestions.silence-body",
                    "New addresses will not be offered for as long as you choose. "
                    + "They keep collecting under Suggested addresses."),
                primaryAction: {
                    label: tr("tray.suggestions.for-30-minutes", "For 30 minutes"),
                    actionId: "suggestions-silence-30m",
                    accent: false
                },
                secondaryAction: {
                    label: tr("tray.suggestions.for-2-hours", "For 2 hours"),
                    actionId: "suggestions-silence-2h"
                },
                tertiaryAction: {
                    label: tr("tray.suggestions.for-4-hours", "For 4 hours"),
                    actionId: "suggestions-silence-4h"
                },
                extraActions: [{
                    label: tr("tray.suggestions.for-8-hours", "For 8 hours"),
                    actionId: "suggestions-silence-8h"
                }, {
                    label: tr("tray.suggestions.until-restart", "Until restart"),
                    actionId: "suggestions-silence-restart"
                }],
                // Closing the chooser is not an answer — it must not pick a length.
                dismissActionId: "suggestions-silence-cancel",
                autoRetireMs: _promptAutoRetireMs
            })
        }
        if (promptWindow && promptWindow.visible && _autoRuleActiveIds.length > 0) {
            _autoRuleActiveIds = []
            _silenceChoiceReplacedOffer = true
            show()
            return
        }
        _silenceChoiceReplacedOffer = false
        _presentOrQueue("suggestions-silence", show, true)
    }

    /// One entry turns the rules off; how long is asked here, the way the
    /// suggestions pause asks (the tray cannot carry a submenu).
    function _showPauseChoice() {
        _presentOrQueue("pause-term", function() {
            _presentPrompt({
                titleText: tr("tray.pause.title", "Turn off rules"),
                bodyText: tr("tray.pause.body",
                    "Your rules and leak protection stop for the time you choose and come back on their own."),
                primaryAction: {
                    label: tr("dialog.safe-disable.term.fifteen-minutes", "In 15 minutes"),
                    actionId: "pause-term-fifteen-minutes",
                    accent: false
                },
                secondaryAction: {
                    label: tr("dialog.safe-disable.term.one-hour", "In 1 hour"),
                    actionId: "pause-term-one-hour"
                },
                tertiaryAction: {
                    label: tr("dialog.safe-disable.term.four-hours", "In 4 hours"),
                    actionId: "pause-term-four-hours"
                },
                extraActions: [{
                    label: tr("dialog.safe-disable.term.until-restart",
                        "After the computer or the service restarts"),
                    actionId: "pause-term-until-restart"
                }, {
                    label: tr("dialog.safe-disable.term.until-resumed", "When I turn them back on"),
                    actionId: "pause-term-until-resumed"
                }],
                dismissActionId: "pause-term-cancel",
                autoRetireMs: _promptAutoRetireMs
            })
        }, true)
    }

    function _onPauseTermChoice(action) {
        var term = action.substring("pause-term-".length)
        if (term !== "cancel" && bridgeAvailable
                && typeof nrrNativeBridge.rpcRoutingPauseFor === "function") {
            var prev = tray.routingPaused
            tray.routingPaused = true
            var corr = nrrNativeBridge.rpcRoutingPauseFor(term, "tray")
            tray.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
                if (!ok) {
                    console.log("tray pause failed:", code, msg)
                    tray.routingPaused = prev
                    tray._notePauseFailed(code)
                }
            })
        }
        _scheduleDrain()
    }

    /// The menu has closed; a tick that went back is not an answer.
    function _notePauseFailed(code) {
        var body = tray.tr("tray.pause.failed", "Could not turn the rules off: ")
            + Pure.ipcErrorLabel(code, null, tray.tr)
        tray._presentOrQueue("pause-failed", function() {
            _presentPrompt({
                titleText: tray.tr("tray.pause.title", "Turn off rules"),
                bodyText: body,
                dismissActionId: "pause-failed-dismiss",
                autoRetireMs: tray._infoNoticeMs
            })
        }, true)
    }

    function _onSuggestionsSilenceChoice(action) {
        var hours = {
            "suggestions-silence-30m": 0.5,
            "suggestions-silence-2h": 2,
            "suggestions-silence-4h": 4,
            "suggestions-silence-8h": 8,
            "suggestions-silence-restart": 0
        }[action]
        var replacedOffer = _silenceChoiceReplacedOffer
        _silenceChoiceReplacedOffer = false
        if (hours !== undefined) {
            _silenceSuggestions(hours)
        } else if (replacedOffer) {
            // Through the queue: re-showing inside the closing pass kills the tray.
            _noticeQueue = [{ kind: "auto-rules",
                              show: function() { tray._fetchAutoRuleCandidates() } }]
                .concat(_noticeQueue.filter(function(n) { return n.kind !== "auto-rules" }))
        }
        _scheduleDrain()
    }

    function routeLabel(role) {
        return Rules.routeDisplayLabel(role, routePrimaryLabel, routeSecondaryLabel, tr)
    }

    function tr(key, fallbackText) {
        var activeLanguage = String(language || "").toLowerCase().replace(/_/g, "-")
        activeLanguage = activeLanguage.split(".")[0].split("@")[0]
        var activeMap = localeCatalog[activeLanguage] || {}
        if (activeMap[key] === undefined) {
            var baseLanguage = activeLanguage.split("-")[0]
            activeMap = localeCatalog[baseLanguage] || activeMap
        }
        var fallbackMap = localeCatalog["en"] || {}
        if (activeMap[key] !== undefined) return activeMap[key]
        if (fallbackMap[key] !== undefined) return fallbackMap[key]
        if (fallbackText !== undefined) return fallbackText
        return key
    }

    function actionById(actionId) {
        for (var i = 0; i < primaryActions.length; i += 1) {
            if (primaryActions[i].id === actionId) return primaryActions[i]
        }
        for (var j = 0; j < quickActions.length; j += 1) {
            if (quickActions[j].id === actionId) return quickActions[j]
        }
        return null
    }

    function actionLabel(actionId, fallbackText) {
        var action = actionById(actionId)
        return action ? action.label : fallbackText
    }

    function actionEnabled(actionId, fallbackEnabled) {
        var action = actionById(actionId)
        return action ? !!action.enabled : fallbackEnabled
    }

    /// Diagnostics in the main window, at the security alert that refused a change.
    function openSecurityAlerts() {
        if (typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                && typeof nrrNativeBridge.openMainGuiFocused === "function")
            nrrNativeBridge.openMainGuiFocused("diagnostics", "security-alerts", "{}")
        else
            triggerAction("diagnostics")
    }

    function triggerAction(actionId) {
        if (typeof nrrNativeBridge !== "undefined" && nrrNativeBridge && nrrNativeBridge.triggerTrayAction) {
            nrrNativeBridge.triggerTrayAction(actionId)
            if (actionId === "exit-application") Qt.quit()
            return
        }
        console.log(actionMarker + actionId)
        if (actionId === "exit-application") Qt.quit()
    }

    function loadContext() {
        var args = Qt.application.arguments
        for (var i = 0; i < args.length; i += 1) {
            if (args[i].indexOf("--nrr-auto-close-ms=") === 0) {
                autoCloseMs = Number(args[i].slice("--nrr-auto-close-ms=".length))
            }
        }

        // The host parses the context file; when it could not, nothing here can.
        if (typeof nrrLaunchContext === "undefined" || !nrrLaunchContext) return
        context = nrrLaunchContext
        language = context.language || "en"
        localeCatalog = context.localeCatalog || {}
        statusKey = context.statusKey || ""
        statusAccessibilityKey = context.statusAccessibilityKey || ""
        statusLine = context.statusLine || statusLine
        statusAccessibilityText = context.statusAccessibilityText || ""
        routePrimaryLabel = String(context.routePrimaryLabel || "")
        routeSecondaryLabel = String(context.routeSecondaryLabel || "")
        iconFileUrl = context.iconFileUrl || ""
        assetsRootUrl = String(context.assetsRootUrl || "")
        theme = context.theme || theme
        platformProfile = context.platformProfile || platformProfile
        primaryActions = context.primaryActions || []
        quickActions = context.quickActions || []
        showNotifications = context.showNotifications !== false
        notifySuggestionChanges = context.notifySuggestionChanges !== false
        notifyBlockNotices = context.notifyBlockNotices !== false
        notifyRuleDuplicates = context.notifyRuleDuplicates !== false
        hideBlockNoticeAddresses = context.hideBlockNoticeAddresses === true
        if (context.trayNoticeOpacityPercent !== undefined) {
            noticeOpacityPercent = parseInt(context.trayNoticeOpacityPercent) || 100
        }
        _takeAppearance(Pure.trayAppearanceOf(context))
    }

    function _takeAppearance(appearance) {
        if (!appearance) return
        fontScalePercent = appearance.fontScalePercent
        systemFont = appearance.systemFont
    }

    // ── What the tray says about itself ──────────────────────────────────────
    //
    // The launch context carries a status decided before the tray had spoken to
    // anything, so it can only be a placeholder. Everything below is derived
    // from what the tray has actually observed: the service's own state, whether
    // its event stream is live, and whether the service reports an active rule
    // set. A user hovering the icon gets an answer to "is this working right
    // now", which is the only question the icon is ever asked.

    /// Whether the service has told us what it is enforcing. False until the
    /// first answer arrives and again whenever the service goes away.
    property bool _enforcementKnown: false
    /// Whether the service reports an active rule set.
    property bool _enforcementActive: false
    property bool _enforcementFetchInFlight: false

    /// Ask the service what it is enforcing. Cheap (the health probe is the
    /// operation built for frequent calls) and event-driven: startup, service
    /// state changes, and the pushes that can change the answer.
    function _refreshEnforcementState() {
        if (!bridgeAvailable || !rpc
                || typeof nrrNativeBridge.rpcServiceHealthGet !== "function") return
        if (_enforcementFetchInFlight) return
        var corr = nrrNativeBridge.rpcServiceHealthGet()
        if (!corr || corr === "") return
        _enforcementFetchInFlight = true
        rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            tray._enforcementFetchInFlight = false
            if (!ok || !payload) {
                // Not an outage on its own — the tooltip falls back to saying
                // only what it does know.
                tray._enforcementKnown = false
                console.log("tray health probe failed:", code, msg)
                tray.refreshTooltip()
                return
            }
            var revision = String(payload["active-revision-id"]
                || payload.activeRevisionId || "")
            tray._enforcementActive = revision !== ""
            tray._enforcementKnown = true
            tray._onSystemDnsReading(Pure.systemDnsNotRestored(payload))
            tray._onDnsForeignReading(Pure.dnsUpstreamForeignOnly(payload))
            tray.refreshTooltip()
        })
    }

    on_EnforcementKnownChanged: refreshTooltip()
    on_EnforcementActiveChanged: refreshTooltip()
    on_TraySubscribedChanged: refreshTooltip()

    /// One line describing the live state, or "" when the tray has observed
    /// nothing yet (preview builds without the bridge) and the launch-time text
    /// is all there is.
    function _liveStatusLine() {
        if (!bridgeAvailable) return ""
        var slug = _serviceStatusSlug(serviceStatus)
        if (slug === "not-installed")
            return tr("tray.tooltip.service-not-installed",
                "Service not installed — click to install")
        if (slug === "stopped")
            return tr("tray.tooltip.service-stopped", "Service stopped — click to start")
        if (slug === "pending")
            return tr("tray.tooltip.service-pending", "Service changing state...")
        if (slug === "unknown")
            return tr("tray.tooltip.service-unknown", "Cannot read service status")
        if (_contractSkew !== "")
            return tr("tray.tooltip.contract-skew",
                "Program and service versions differ — rules cannot be changed for now")
        // The service runs. Whether anything is being applied is a separate
        // question, and answering it wrongly is what sent a user looking for a
        // connection problem that did not exist.
        // Only claimed once an attempt has actually FAILED: between startup and
        // the first answer nothing is wrong yet, and an icon that cries outage
        // for a second on every launch teaches the user to ignore it.
        if (!_traySubscribed && _lastSubscribeFailureCode !== "")
            return tr("tray.tooltip.no-updates",
                "The service is running, but the program is not getting news from it")
        if (routingPaused)
            return tr("routing.status.tray-tooltip-paused",
                "Rules disabled — click to enable")
        if (_enforcementKnown && !_enforcementActive)
            return tr("tray.tooltip.no-rules-applied",
                "NetRuleRouter — your rules are not working yet")
        if (_enforcementKnown && _enforcementActive)
            return tr("tray.tooltip.rules-applied",
                "NetRuleRouter — your rules are working")
        return tr("tray.tooltip.service-running", "NetRuleRouter — Service running")
    }

    function refreshTooltip() {
        var live = _liveStatusLine()
        if (live !== "") {
            // The menu header shows the same string: two surfaces of one icon
            // must not disagree about what is happening.
            statusLine = live
            tooltip = live
            return
        }
        var base = statusAccessibilityText !== ""
            ? statusLine + "\n" + statusAccessibilityText
            : statusLine
        if (routingPaused) {
            base = base + "\n" + tr("routing.status.tray-tooltip-paused",
                "Rules disabled — click to enable")
        }
        tooltip = base
    }

    /// Re-read the system appearance and re-resolve the tray's own theme.
    ///
    /// The tray carries resolved slugs, not the token set, so "system" is
    /// resolved here the same way the shell resolves it: the system's answer
    /// IS the effective mode, and an explicit light/dark choice is left alone.
    function refreshSystemAppearance() {
        var correlationId = rpc.rpcSystemTheme()
        if (!correlationId || correlationId === "") return
        rpc.registerRpcCallback(correlationId, function(ok, payload) {
            if (!ok || !payload) return
            var mode = String(payload.systemMode || "")
            if (mode !== "light" && mode !== "dark" && mode !== "high-contrast") return
            var current = tray.theme || {}
            if (String(current.systemMode || "") === mode) return
            var next = Object.assign({}, current)
            next.systemMode = mode
            next.systemModeDetected = payload.systemModeDetected !== false
            if (String(next.selectedMode || "system") === "system") next.effectiveMode = mode
            tray.theme = next
            uiTheme.themeMode = String(next.effectiveMode || "light")
        })
    }

    Component.onCompleted: {
        loadContext()
        if (statusKey !== "") statusLine = tr(statusKey, statusLine)
        if (statusAccessibilityKey !== "") statusAccessibilityText = tr(statusAccessibilityKey, statusAccessibilityText)
        applyTrayIcon()
        refreshTooltip()
        _noticeSite = _readNoticeSite()
        // Started for one card: no icon to leave behind.
        visible = _noticeSite === ""

        // Wire bridge: connect rpcResponse + pushEvent,
        // fetch current pause state, subscribe to push.
        if (bridgeAvailable) {
            nrrNativeBridge.rpcResponse.connect(rpc.handleRpcResponse)
            if (typeof nrrNativeBridge.pushEvent !== "undefined") {
                nrrNativeBridge.pushEvent.connect(handlePushEvent)
            }
            _refreshRoutingPaused()
            // The desktop can switch light/dark while the tray sits in the
            // notification area for days. Its own prompt windows are themed
            // from this snapshot, so without the refresh they keep the
            // appearance the machine had when the tray started.
            if (typeof nrrNativeBridge.systemAppearanceChanged !== "undefined") {
                nrrNativeBridge.systemAppearanceChanged.connect(refreshSystemAppearance)
            }
            _subscribeStatusUpdatesTray()
            // Sidecar, not the service: this is the one source that answers
            // while the service is stopped, which is when the menu would
            // otherwise have nothing to show.
            _loadExternalAddressCache()
        }
        if (_noticeSite !== "") _showSiteNotice()

        if (autoCloseMs > 0) {
            autoCloseTimer = Qt.createQmlObject("import QtQuick 2.15; Timer { repeat: false }", tray, "autoCloseTimer")
            autoCloseTimer.interval = autoCloseMs
            autoCloseTimer.triggered.connect(function() { Qt.quit() })
            autoCloseTimer.start()
        }


        // Poll the Full-reset tray-shutdown
        // flag. The main GUI's "Full reset → close everything" writes it
        // (`requestTrayShutdown`); consuming it here quits the tray so the
        // whole app winds down for the reset to take effect on next launch.
        shutdownPollTimer = Qt.createQmlObject(
            "import QtQuick 2.15; Timer { interval: 250; running: true; repeat: true }",
            tray, "shutdownPollTimer")
        shutdownPollTimer.triggered.connect(function() {
            if (typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                    && typeof nrrNativeBridge.consumeTrayShutdownRequest === "function"
                    && nrrNativeBridge.consumeTrayShutdownRequest()) {
                Qt.quit()
            }
        })

        // Service status poller. The tray polls at 10 s
        // (vs 2 s in the Settings panel) because a tray-only display
        // doesn't need sub-second freshness, and lower cadence keeps
        // the SCM query off the hot path.
        if (typeof nrrServiceController !== "undefined" && nrrServiceController) {
            nrrServiceController.statusChanged.connect(function() {
                var newStatus = parseInt(nrrServiceController.status)
                // `_traySubscribed` latches true on a
                // successful subscribe and nothing ever resets it, so if the
                // service process dies and later restarts, the tray keeps
                // believing it's subscribed and stops receiving push updates
                // forever. Reset the latch whenever the service isn't Running
                // (4) so the existing `!_traySubscribed` retry guard on
                // serviceStatusTimer re-arms and re-subscribes once it's back.
                if (newStatus !== 4) _traySubscribed = false
                serviceStatus = newStatus
            })
            serviceStatus = parseInt(nrrServiceController.status)
            nrrServiceController.refreshStatus()
            serviceStatusTimer = Qt.createQmlObject(
                "import QtQuick 2.15; Timer { interval: 10000; running: true; repeat: true }",
                tray, "serviceStatusTimer")
            serviceStatusTimer.triggered.connect(function() {
                if (typeof nrrServiceController !== "undefined" && nrrServiceController) {
                    nrrServiceController.refreshStatus()
                }
                // Self-heal a cold-start subscribe that failed while the
                // service was down: retry on the 10s cadence until it succeeds so
                // the tray resumes receiving live pushes without a restart.
                if (!_traySubscribed && bridgeAvailable)
                    _subscribeStatusUpdatesTray()
            })
        }
    }

    property var serviceStatusTimer: null

    // The tray's StatusUpdates subscription is per-pipe-
    // connection and was issued once at startup; if the service was down then it
    // never retried. Make it re-callable and retry on the 10s status timer until
    // it succeeds so tray pushes self-heal after a cold start.
    property bool _traySubscribed: false
    // Tracks the failure code from the PREVIOUS attempt so the retry loop
    // can tell a state transition (first failure, or the failure reason
    // changed) from a plain repeat of the same ongoing outage. Cleared on
    // success. Without this, a genuinely-down service logged an identical
    // line every 10 s for as long as the outage lasted (248 lines across
    // one HW run) — the retry cadence itself is fine, only the logging
    // volume needed trimming.
    property string _lastSubscribeFailureCode: ""
    // The tooltip states whether the event stream is live, so a change in either
    // of these has to be reflected there.
    on_LastSubscribeFailureCodeChanged: refreshTooltip()
    /// Notices the service raised while nothing was subscribed. One summary
    /// notice, not one window per entry.
    property Timer _blockNoticeBacklogTimer: Timer {
        interval: 10000
        repeat: false
        onTriggered: tray._drainBlockNoticeJournal()
    }
    property int _blockNoticeBacklogRequestSerial: 0

    function _drainBlockNoticeJournal() {
        if (!blockNoticesSupported) return
        if (!showNotifications || !notifyBlockNotices) return
        if (!bridgeAvailable || !rpc
                || typeof rpc.rpcBlockNoticeJournalList !== "function") return
        var corr = rpc.rpcBlockNoticeJournalList()
        if (!corr || corr === "") return
        var serial = ++_blockNoticeBacklogRequestSerial
        rpc.registerRpcCallback(corr, function(ok, p) {
            if (serial !== tray._blockNoticeBacklogRequestSerial) return
            if (!ok || !p) return
            var summary = Pure.blockNoticeBacklog(p.entries)
            if (!summary) return
            tray._showBlockNoticeBacklog(summary)
        })
    }

    function _showBlockNoticeBacklog(summary) {
        var names = effectiveHideBlockNoticeAddresses ? [] : summary.shown
        var count = summary.count
        // The sentence holds no other digits, so the first match is the count.
        var body = Plurals.counted(tr, "notifications.block-notice.backlog.counted.", count,
                "The service blocked {count} connection while NetRuleRouter was not open.",
                "The service blocked {count} connections while NetRuleRouter was not open.")
            .replace(String(count), "<b>" + String(count) + "</b>")
        if (names.length > 0) {
            var list = names.map(function(n) { return _escapeMarkup(Pure.displayText(n)) }).join(", ")
            if (summary.more > 0) {
                list = list + ", "
                    + tr("notifications.block-notice.backlog.more", "and {count} more")
                        .replace("{count}", String(summary.more))
            }
            body = body + "<br>" + tr("notifications.block-notice.backlog.destinations",
                "Destinations: {list}.").replace("{list}", list)
        }
        _offerNotice("block-notice-backlog", "block-notice-backlog", function() {
            var presented = _presentPrompt({
                titleText: tr("notifications.block-notice.backlog.title",
                    "Blocked while the app was closed"),
                bodyText: body,
                bodyRichText: true,
                primaryAction: {
                    label: tr("action.close", "Close"),
                    actionId: "block-notice-backlog-dismiss",
                    accent: true
                },
                secondaryAction: _noticeMuteAction("block-notice-backlog"),
                dismissActionId: "block-notice-backlog-dismiss",
                autoRetireMs: _promptAutoRetireMs
            })
            // The queue can be dropped, muted, or outlive the process. Only
            // a window that actually opened has delivered this summary.
            if (presented && summary.throughId > 0) {
                var ackCorr = rpc.rpcBlockNoticeJournalAck({ "through-id": summary.throughId })
                if (ackCorr) rpc.registerRpcCallback(ackCorr, function(ackOk, ackPayload, code, msg) {
                    if (!ackOk) console.warn("tray journal ack failed:", code, msg)
                })
            }
        })
    }

    /// Which side is behind on the wire contract; writes are refused across it.
    property string _contractSkew: ""
    function _refreshContractSkew() {
        if (typeof nrrNativeBridge === "undefined" || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcServiceInfo !== "function")
            return
        var corr = nrrNativeBridge.rpcServiceInfo()
        rpc.registerRpcCallback(corr, function(ok, p) {
            if (!ok || !p) return
            tray._contractSkew = Pure.contractSkew(p, Pure.WIRE_CONTRACT_REVISION)
            tray.refreshTooltip()
        })
    }

    function _subscribeStatusUpdatesTray() {
        if (!bridgeAvailable
                || typeof nrrNativeBridge === "undefined" || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcStatusUpdatesSubscribe !== "function")
            return
        var corrSub = nrrNativeBridge.rpcStatusUpdatesSubscribe("tray-" + (new Date().getTime()))
        rpc.registerRpcCallback(corrSub, function(ok, p, code, msg) {
            _traySubscribed = ok === true
            if (!ok) {
                var failureCode = String(code)
                if (failureCode !== _lastSubscribeFailureCode) {
                    console.warn("tray subscribe failed:", code, msg)
                    _lastSubscribeFailureCode = failureCode
                } else {
                    console.debug("tray subscribe failed (still):", code, msg)
                }
            } else if (_lastSubscribeFailureCode !== "") {
                console.info("tray subscribe recovered")
                _lastSubscribeFailureCode = ""
            }
            if (ok) {
                // The event stream is live, so the tray can now say what is
                // actually being enforced instead of guessing.
                tray._refreshRoutingPaused()
                tray._refreshEnforcementState()
                tray._refreshContractSkew()
                tray._refreshNoticeMutes(null)
                tray._scheduleSettingsLostCheck()
                tray._readStandingState()
                // Both surfaces drain the same backlog, and the main window
                // does it immediately. Waiting lets its acknowledgement land
                // first, so a user who has both up is told once, not twice.
                tray._blockNoticeBacklogTimer.restart()
            }
        })
    }

    // Qt 6.11 (Windows): the auto-popup of `SystemTrayIcon.menu` on
    // right-click does not fire for tray-only QQmlApplicationEngine apps —
    // the icon registers correctly but the native context menu never opens.
    // Manually invoking `menu.open()` from `onActivated(Context)` reliably
    // shows the menu and routes clicks back to the `MenuItem.onTriggered`
    // handlers (verified empirically — `Exit`, `Open NetRuleRouter`, etc.
    // all work). Keep this workaround until upstream Qt regression is fixed.
    onActivated: function(reason) {
        if (reason === SystemTrayIcon.Trigger) {
            triggerAction("open-main-window")
        } else if (reason === SystemTrayIcon.Context && menu) {
            menu.open()
        }
    }

    menu: Menu {
        id: trayMenu
        onAboutToShow: { tray._pauseNowMs = Date.now(); tray._refreshMenuState() }

        MenuItem {
            text: tray._menuHeader[0]
            enabled: false
        }
        MenuItem {
            visible: tray._menuHeader.length > 1
            text: visible ? tray._menuHeader[1] : ""
            enabled: false
        }
        // Clicking copies; with nothing known yet the same click goes and finds
        // it, so the row is never a dead end.
        MenuItem {
            visible: tray._externalPrimary !== ""
            text: tray._externalRouteLine(
                tray.tr("tray.external.main-route", "Main connection"),
                tray._externalPrimary,
                tray._externalPrimaryCachedAtMs)
            onTriggered: tray._takeExternalAddresses()
        }
        MenuItem {
            visible: tray._externalSecondary !== ""
            text: tray._externalRouteLine(
                tray.tr("tray.external.additional-route", "Additional connection"),
                tray._externalSecondary,
                tray._externalSecondaryCachedAtMs)
            onTriggered: tray._takeExternalAddresses()
        }
        MenuItem {
            visible: tray._externalPrimary === "" && tray._externalSecondary === ""
            text: tray._externalUnknownLine()
            onTriggered: tray._takeExternalAddresses()
        }
        MenuSeparator {}
        MenuItem {
            text: tr("tray.menu.open", "Open")
            enabled: actionEnabled("open-main-window", true)
            onTriggered: triggerAction("open-main-window")
        }
        MenuItem {
            text: tr("tray.menu.add-rule", "Add rule…")
            onTriggered: tray.openAddRule()
        }
        // The offer notice retires itself, so without a way back the addresses
        // are gone until the service happens to re-announce them.
        MenuItem {
            text: tray._autoRulePendingCount > 0
                ? tr("tray.menu.suggestions-count", "Suggested addresses ({count})")
                    .replace("{count}", String(tray._autoRulePendingCount))
                : tr("tray.menu.suggestions", "Suggested addresses")
            enabled: tray.serviceStatus === 4
            onTriggered: tray.showAutoRuleSuggestions()
        }
        MenuSeparator {}
        // Leak protection: the three levels as one exclusive group under a
        // header row, not a submenu (Qt 6.10's D-Bus menu crashes the tray
        // walking one). "Routed sites" is greyed out while unmatched traffic
        // goes through the additional connection.
        MenuItem {
            text: tr("settings.routing.kill-switch.title", "Leak protection")
            enabled: false
        }
        MenuItemGroup {
            id: leakMenuGroup
            exclusive: true
        }
        MenuItem {
            id: leakOffMenuItem
            group: leakMenuGroup
            checkable: true
            text: tr("settings.routing.leak-protection.option-off", "Off")
            enabled: tray.serviceStatus === 4
            onTriggered: tray._setLeakProtection("off")
        }
        MenuItem {
            id: leakSitesMenuItem
            group: leakMenuGroup
            checkable: true
            text: tr("settings.routing.leak-protection.option-sites", "Routed sites")
            enabled: tray.serviceStatus === 4
                && Pure.leakProtectionChoices(tray._routeMode).indexOf("sites") >= 0
            onTriggered: tray._setLeakProtection("sites")
        }
        MenuItem {
            id: leakEverythingMenuItem
            group: leakMenuGroup
            checkable: true
            text: tr("settings.routing.leak-protection.option-everything", "Everything")
            enabled: tray.serviceStatus === 4
            onTriggered: tray._setLeakProtection("everything")
        }
        MenuSeparator {}
        MenuItem {
            text: tray.routingPaused
                ? tr("action.resume-rules", "Turn rules on")
                    + (tray._pauseLeftText() !== "" ? " (" + tray._pauseLeftText() + ")" : "")
                : tr("tray.menu.pause-rules", "Turn off rules…")
            enabled: true
            onTriggered: {
                if (!tray.routingPaused) {
                    tray._showPauseChoice()
                    return
                }
                var nextPaused = false
                tray._pauseResumesAtMs = -1
                tray._pauseUntilRestart = false
                if (tray.bridgeAvailable) {
                    var prev = tray.routingPaused
                    tray.routingPaused = nextPaused
                    var corr = nrrNativeBridge.rpcRoutingPauseToggle(
                        nextPaused, "tray-toggle")
                    tray.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
                        if (!ok) {
                            console.log("tray pause toggle failed:", code, msg)
                            tray.routingPaused = prev
                        }
                        // On success, the push event will reaffirm
                        // `routingPaused` (idempotent).
                    })
                } else {
                    tray.routingPaused = nextPaused
                }
                triggerAction(nextPaused ? "pause-rules" : "resume-rules")
            }
        }
        // Only offered while suggestions are a thing that happens: in `auto`
        // mode nothing is ever proposed, so a "stop proposing" entry would be
        // a control over nothing. The length is chosen in the prompt window,
        // not a submenu: Qt 6.10's D-Bus menu crashes the tray walking one.
        MenuItem {
            text: tray._suggestionsSilenced
                ? tr("tray.suggestions.resume", "Suggest addresses again")
                : tr("tray.suggestions.silence-menu", "Do not suggest addresses…")
            visible: tray._autoRulesMode === "suggest"
            onTriggered: {
                if (tray._suggestionsSilenced) {
                    tray._resumeSuggestions()
                } else {
                    tray._showSuggestionsSilenceChoice()
                }
            }
        }
        // The way back out of `auto`. Without it the toast's "add
        // automatically" is a one-way door: nothing is proposed any more, so
        // the submenu above is hidden and the only remaining control is a combo
        // box three screens deep in the window.
        MenuItem {
            text: tr("tray.suggestions.stop-automatic", "Stop adding automatically")
            visible: tray._autoRulesMode === "auto"
            onTriggered: tray._setAutoRulesMode("suggest", null)
        }
        // Starting and stopping is everyday and stays. Installing, removing and
        // the recovery actions are administration — they belong to the window,
        // where their consequences can be explained; a tray menu that carries
        // them is a menu nobody can read at a glance.
        MenuSeparator { visible: serviceStatus === 2 || serviceStatus === 4 }
        MenuItem {
            text: tr("tray.menu.start-service", "Start service")
            visible: serviceStatus === 2
            enabled: visible
            onTriggered: {
                if (typeof nrrServiceController !== "undefined" && nrrServiceController) {
                    nrrServiceController.startService()
                }
            }
        }
        MenuItem {
            text: tr("tray.menu.stop-service", "Stop service")
            visible: serviceStatus === 4
            enabled: visible
            onTriggered: {
                if (typeof nrrServiceController !== "undefined" && nrrServiceController) {
                    nrrServiceController.stopService()
                }
            }
        }
        MenuSeparator {}
        MenuItem {
            text: actionLabel("exit-application", tr("action.exit-application", "Exit"))
            enabled: actionEnabled("exit-application", true)
            onTriggered: triggerAction("exit-application")
        }
    }
}
