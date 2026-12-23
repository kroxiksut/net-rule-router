import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../../components"
import "../../lib/pure.js" as Pure
import "../../lib/rules.js" as Rules

// Routing-control panel: pause toggle (persistent per-SID)
// + the apply-failure-policy radios + retention. Mounted
// inside SettingsSection's "routing" category. The pause/failure-policy
// surfaces are mock-backed for now; a later revision routes them through IPC ops
// (RoutingPauseToggle, ApplyFailurePolicySet).
ColumnLayout {
    id: panel
    property var root
    spacing: root.uiTheme.spacingMd

    // Shorthands for the two service-backed capabilities this panel gates on;
    // every control below that rides the shared stability config or the
    // local-networks ops reads one of them instead of asking the profile itself.
    readonly property bool stabilitySupported: root.serviceStabilitySupported
    readonly property bool localNetworksSupported: root.localNetworksSupported

    // Protocol bitmask leak protection cuts (TCP=1, UDP=2,
    // ICMP=4, IGMP=8, GRE=16, ESP=32, Other=64). All = 127 (the default).
    property int ksProtocols: 0x7F
    // "Treat a domain as `domain` + `*.domain`". Default ON.
    //  — a rule for a site is expected to cover that site's
    // subdomains, and the widening only ever adds coverage towards the route
    // the rule already names. Read from the live per-SID policy on mount.
    property bool includeSubdomains: true
    // How a SHARED secondary IP (an address a routed domain
    // shares with other sites) is handled. Slug: majority-of-ip (default) |
    // majority-of-rules | any-rule-domain. Read from the live per-SID policy.
    property string sharedIpPolicy: "majority-of-ip"
    // Leak protection as the service holds it: "off" | "sites" | "everything".
    property string leakProtection: "off"
    // Default route for unmatched traffic, as the service holds it.
    property string routeMode: ""
    // The level in force under the current default route ("sites" under the
    // additional connection means "everything").
    readonly property string leakEffective: Pure.coerceLeakProtection(routeMode, leakProtection)
    readonly property bool leakOn: leakEffective !== "off"
    // The bound additional connection, as the service holds it: the terminal
    // UI reads the same snapshot binding.
    readonly property bool secondaryBound: root._servicePolicySecondaryBound === true
    // The routing settings offered right now; the terminal UI asks the same.
    readonly property var offered: Pure.offeredRoutingSettings(
        root.platformProfile ? root.platformProfile.supports : null,
        panel.enforcementMode, panel.leakEffective, panel.secondaryBound, panel.fakeIpEnabled)
    // "While everything is held, look up site names over the main connection". Acts
    // only when everything is blocked. Default true: with DNS cut too, the
    // outage is a total blackout. Read from the per-SID policy.
    property bool allowDnsOverPrimary: true
    // Shared-IP strictness of leak protection. false (default) =
    // "smart": addresses the census has seen on ordinary (non-rule) sites are
    // NOT pinned/blocked, so a shared CDN front-end never cuts an innocent
    // co-tenant (the 0719 search.example collateral). true = "strict": pin every
    // routed address regardless of sharing. Snapshot is the SSOT (no prefs
    // mirror), like the DoH-lockdown toggle.
    property bool ksStrictSharedIps: false
    // What happens to the companion domains found for a routed site (the
    // CDN/media hosts its rules do not cover yet): "off" = do not collect;
    // "suggest" (default) = collect and offer them, apply nothing; "auto" =
    // apply and record them in the user's rules. Per-SID service setting; the
    // snapshot is the SSOT (no prefs mirror), like the DoH-lockdown toggle.
    property string autoRulesMode: "suggest"
    property bool autoRulesEagerDeliveryNames: false
    // Main-link checking: the opt-in plus the bounds one pass may cost. Off by
    // default — a check is an outgoing connection, so it happens when the user
    // asks unless they say otherwise.
    property bool primaryProbeAuto: false
    property int primaryProbeTimeoutMs: 1500
    property int primaryProbeMaxTargets: 8
    property int primaryProbeRepeatSecs: 300
    property bool primaryProbeLimitsExpanded: false
    property bool localNetworksAutoAccept: false
    // Short names for a connection that announces no domain: the opt-in and
    // the domain the user named. Per-SID service setting.
    property bool shortNameCompletion: false
    property string shortNameSuffix: ""
    // Application rules take every address their program uses. Per-SID
    // service setting; the snapshot is the SSOT.
    property bool appRulesTakeAllAddresses: false
    /// What forwarded traffic gets while the tunnel is down; "" until answered.
    property string forwardedOutage: ""
    // Ask for the additional route's external address on every connect. On by
    // default: a couple of tiny requests through the tunnel per connect.
    property bool externalAddressAutoCheck: true
    // A clicked radio no longer follows its `checked:` binding.
    onForwardedOutageChanged: {
        forwardedAsComputerRadio.checked = forwardedOutage === "as-computer"
        forwardedUnprotectedRadio.checked = forwardedOutage === "unprotected"
    }
    function _shortNamesApplied(enabled, domain) {
        panel.shortNameCompletion = enabled
        panel.shortNameSuffix = domain
    }
    // A refused write leaves the service as it was, so the box shows that.
    function _shortNamesRefused() {
        shortNameCheck.checked = panel.shortNameCompletion
    }
    // Enforcement mechanism (machine-wide): "resolver" (the default, a local
    // DNS resolver that routes before the app connects) or the legacy
    // "reactive" mode that watches system DNS. Read from the service.
    property string enforcementMode: "reactive"
    // Virtual-address routing (`fake-ip-enabled`, machine-wide). Acts only in
    // resolver mode, which hands out the addresses. Snapshot is the SSOT.
    property bool fakeIpEnabled: false
    // Fake-IP UDP relay (`fake-ip-udp-relay`, machine-wide), acting only while
    // fake-IP is on. Defaults OFF: every read tests `=== true`.
    property bool fakeIpUdpRelay: false
    // Fake-IP instant reset (`fake-ip-instant-rst`, machine-wide): a relay dial
    // refused while the additional route is unresolved resets the client at
    // once. Acts only while fake-IP is on. Defaults ON: every read tests
    // `!== false`.
    property bool fakeIpInstantRst: true
    // DNS through the tunnel (`dns-via-secondary`, machine-wide): where the
    // service's own lookups leave from, in either enforcement mode, once an
    // additional connection is bound. Snapshot is the SSOT.
    property bool dnsViaSecondary: false
    // Fast DNS answers (`dns-fast-answers`, machine-wide): the local resolver
    // trades a small route-install race for answer latency, so resolver mode
    // only. Defaults ON: every read tests `!== false`.
    property bool dnsFastAnswers: true
    // "Detailed mode" (Experimental settings, device-local, off by default)
    // shows the tuning knobs: the fake-IP UDP relay and instant reset, and the
    // protocols leak protection cuts. Only visibility changes.
    readonly property bool detailedModeOn: root.uiRevision >= 0
        ? (root.prefs.routingDetailedMode === true) : false
    // Live integrity verdict of the bundled virtual-adapter
    // driver, from `third-party.components.list`: "" (not loaded yet),
    // "genuine" | "untrusted" | "missing", or "none" when this build ships no
    // driver binary at all (Linux/macOS — kernel TUN is native; line hides).
    property string fakeIpDriverVerdict: ""
    // Resolve rule domains bypassing the OS hosts/adblock file.
    // Default true. Per-SID service setting, mirrored in prefs.
    property bool resolveHostsBypass: true
    // The service snapshot owns the DNS-blocking choice and verdict.
    property bool dohLockdownEnabled: false
    // When the lockdown applies: "leak-protection-only" (default,
    // recommended — only while leak protection is on) | "always".
    property string dohLockdownScope: "leak-protection-only"
    property bool dohLockdownAuto: true
    property var dohLockdownEffective: null
    readonly property var confirmedDohPolicy: root._serviceRoutePolicy
    onConfirmedDohPolicyChanged: {
        var cur = panel.confirmedDohPolicy || {}
        if (typeof root._routingBackendConnected !== "function"
                || !root._routingBackendConnected()) {
            panel.dohLockdownEffective = null
            return
        }
        panel.dohLockdownAuto = root._routePolicyEffective(cur, "doh-lockdown-auto")
        panel.dohLockdownEnabled = root._routePolicyEffective(cur, "doh-lockdown-enabled")
        panel.dohLockdownScope = root._routePolicyEffective(cur, "doh-lockdown-scope")
        panel.leakProtection = root._routePolicyEffective(cur, "leak-protection")
        panel.dohLockdownEffective = typeof cur["doh-lockdown-effective"] === "boolean"
            ? cur["doh-lockdown-effective"] : null
    }
    readonly property string dohLockdownStatus: Pure.dohLockdownStatus({
        "doh-lockdown-auto": panel.dohLockdownAuto,
        "doh-lockdown-enabled": panel.dohLockdownEnabled,
        "doh-lockdown-scope": panel.dohLockdownScope,
        "leak-protection": panel.leakProtection,
        "doh-lockdown-effective": panel.dohLockdownEffective
    })
    // Hand-set controls show only when the user took the decision over.
    readonly property bool dohLockdownManual: !panel.dohLockdownAuto && panel.dohLockdownEnabled
    // Details and the resolver list follow whether the lockdown applies.
    readonly property bool dohLockdownShown: panel.dohLockdownAuto
        ? panel.dohLockdownEffective === true : panel.dohLockdownEnabled
    // Additional-tunnel liveness window (seconds): how long the tunnel's next
    // hop must stay unreachable before the tunnel counts as down. `0` disables
    // it (the default); anything else is clamped to [5, 3600]. Machine-wide.
    property int livenessWindowSecs: 0
    // When the user picks "Custom…" in the liveness dropdown, reveal the spin
    // box even before a value is committed. Also implied by a non-preset value.
    property bool livenessCustomSelected: false
    ManagedPolicySettings { root: panel.root }

    // Relocated from Diagnostics & Logs: machine-wide,
    // admin-gated routing policy that rides the same service-stability config.
    // rule-scope: keep enforcing while the service runs (even with the app
    // closed). stop-policy: "teardown" (default, all traffic → main link) vs
    // "persist" (keep matched routes on the additional adapter).
    property bool ruleScopeServiceDriven: true
    property string routingStopPolicy: "teardown"
    // The "Show details" disclosures below (leak protection, default-route,
    // fake-IP, DNS-over-secondary, strict-shared-IP, exempt
    // addresses, DoH lockdown) live on `root` — see Main.qml — so switching
    // away from Settings and back never re-collapses them.

    // The excluded addresses as reported by the running service; empty when
    // the service reports only their count. Read through `uiRevision` so a
    // snapshot refresh re-evaluates it.
    readonly property var sharedExemptAddresses: root.uiRevision >= 0
        ? (root.routingState.killSwitchSharedIpExemptionAddresses || []) : []

    // Names for those addresses. A bare list of dotted quads answers "how many"
    // but not "what did it let through", which is the only question worth
    // opening the list for. Resolved from the FQDN cache on demand — one small
    // server-side query per address, off the enforcement path and only while
    // the user is looking at it.
    property var _exemptHostByIp: ({})
    property int _exemptHostRev: 0

    function _exemptAddressLine(ip) {
        var hosts = (panel._exemptHostRev >= 0)
            ? panel._exemptHostByIp[String(ip)] : null
        return (hosts && hosts.length > 0)
            ? (String(ip) + "  —  " + hosts.join(", "))
            : String(ip)
    }
    function _exemptAddressLines() {
        return panel.sharedExemptAddresses.map(panel._exemptAddressLine)
    }

    // ── Local networks under leak protection ─────────────────────────────
    // What the service discovered plus the user's own decisions, exactly as the
    // service composed it: the panel never derives the effective state itself,
    // so what is ticked here and what the enforcement exempts cannot diverge.
    property var localNetworks: []
    property string localNetworkError: ""

    function loadLocalNetworks() {
        if (!panel.localNetworksSupported) return
        if (!root.bridgeAvailable || typeof root.rpc.rpcLocalNetworksGet !== "function") return
        var corr = root.rpc.rpcLocalNetworksGet()
        if (!corr || corr === "") return
        root.rpc.registerRpcCallback(corr, function(ok, payload) {
            if (!ok) return
            panel.localNetworks = (payload || {}).networks || []
        })
    }

    /// Networks the service found and nobody has answered for. Their tick is
    /// the service's default, not a decision, so the offer banner keeps asking
    /// while the list here looks already settled — this is what makes the
    /// difference visible, and the confirm below is what ends it.
    readonly property var undecidedLocalNetworks: {
        var out = []
        for (var i = 0; i < localNetworks.length; i += 1) {
            var entry = localNetworks[i] || {}
            if (entry["decided-by-user"] !== true) out.push(entry)
        }
        return out
    }

    /// Confirm every unanswered network at its current value in one write.
    function confirmUndecidedLocalNetworks() {
        var rows = panel.undecidedLocalNetworks
        if (rows.length === 0) return
        var decisions = []
        for (var i = 0; i < rows.length; i += 1) {
            decisions.push({
                "cidr": String(rows[i].cidr || ""),
                "allowed": rows[i].allowed !== false
            })
        }
        panel._writeLocalNetworks({ "decisions": decisions })
    }

    /// One decision, written straight through — the service answers with the
    /// whole list, which is what the panel then shows. `cidr` may be a network
    /// the service never discovered; it validates and reports back.
    function setLocalNetworkAllowed(cidr, allowed) {
        panel._writeLocalNetworks({ "decisions": [{ "cidr": cidr, "allowed": allowed }] })
    }

    function forgetLocalNetwork(cidr) {
        panel._writeLocalNetworks({ "forget": [cidr] })
    }

    function _writeLocalNetworks(payload) {
        if (!panel.localNetworksSupported) return
        if (!root.bridgeAvailable || typeof root.rpc.rpcLocalNetworksSet !== "function") {
            panel.localNetworkError = root.tr("status.bindings-require-service",
                "Adapter bindings can only be changed while the background service is running.")
            return
        }
        var corr = root.rpc.rpcLocalNetworksSet(payload)
        if (!corr || corr === "") return
        root.rpc.registerRpcCallback(corr, function(ok, response, code, msg) {
            if (!ok) {
                panel.localNetworkError = root.ipcErrorLabel(code)
                return
            }
            panel.localNetworks = (response || {}).networks || []
            // The banner asks about exactly these networks; answering one here
            // must retire it without waiting for the daily re-read.
            if (typeof root.refreshPendingLocalNetworks === "function") {
                root.refreshPendingLocalNetworks()
            }
            var rejected = (response || {}).rejected || []
            panel.localNetworkError = rejected.length === 0
                ? ""
                : panel._localNetworkRejectionText(rejected[0])
        })
    }

    function _localNetworkRejectionText(rejection) {
        var reason = String((rejection || {}).reason || "")
        var cidr = String((rejection || {}).cidr || "")
        if (reason === "not-private") {
            return root.tr("settings.routing.local-networks.reject-not-private",
                "{cidr} is not a local network — only private ranges can be kept reachable.")
                .replace("{cidr}", cidr)
        }
        return root.tr("settings.routing.local-networks.reject-malformed",
            "{cidr} is not a network address. Write it as 10.0.2.0/24.").replace("{cidr}", cidr)
    }

    /// Row subtitle: whose network this is, in the user's terms.
    /// Why a listed network stays closed whatever is answered; "" when the
    /// answer decides.
    function localNetworkReasonText(entry) {
        var reason = String((entry || {}).reason || "")
        if (reason === "too-wide")
            return root.tr("settings.routing.local-networks.reason.too-wide",
                "too wide to be a local network, stays blocked")
        if (reason === "contains-rule-address")
            return root.tr("settings.routing.local-networks.reason.contains-rule-address",
                "holds an address your rules name, stays blocked")
        return ""
    }

    function localNetworkSubtitle(entry) {
        var kind = String((entry || {}).kind || "")
        var adapter = Pure.displayText((entry || {}).adapter)
        if (kind === "manual") {
            return root.tr("settings.routing.local-networks.kind-manual", "added by you")
        }
        if (kind === "main-link") {
            return root.tr("settings.routing.local-networks.kind-main-link",
                "main connection: {name}").replace("{name}", adapter)
        }
        return root.tr("settings.routing.local-networks.kind-virtual-machine",
            "virtual machine: {name}").replace("{name}", adapter)
    }

    function _loadExemptHostNames() {
        var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
        if (!root.bridgeAvailable || bridge === null
                || typeof bridge.rpcCacheEntriesList !== "function") return
        var list = panel.sharedExemptAddresses
        for (var i = 0; i < list.length; i += 1) {
            var ip = String(list[i] || "")
            if (ip === "" || panel._exemptHostByIp.hasOwnProperty(ip)) continue
            panel._resolveExemptHost(bridge, ip)
        }
    }
    function _resolveExemptHost(bridge, ip) {
        var corr = bridge.rpcCacheEntriesList("", 8, ip)
        root.rpc.registerRpcCallback(corr, function(ok, payload) {
            if (!ok) return
            var items = ((payload && payload.page) || {}).items || []
            var hosts = []
            for (var i = 0; i < items.length; i += 1) {
                var e = items[i] || {}
                if (String(e.ip || "") !== ip) continue
                var host = String(e.hostname || "")
                if (host !== "" && hosts.indexOf(host) < 0) hosts.push(host)
            }
            // A plain property mutation is not tracked — bump the revision the
            // labels read through. See LESSONS_LEARNED §1.
            panel._exemptHostByIp[ip] = hosts
            panel._exemptHostRev += 1
        })
    }
    // The disclosure flag lives on `root`, so its change signal is reached
    // through Connections rather than an `on...Changed` handler on `panel`.
    Connections {
        target: root
        function onRoutingSharedExemptAddressesExpandedChanged() {
            if (root.routingSharedExemptAddressesExpanded) panel._loadExemptHostNames()
        }
    }

    // Offline seed. When the per-SID service snapshot is
    // unreachable (service stopped), show the user's saved toggle intent from the
    // UiPrefs mirror instead of falling back to QML property defaults (the bug:
    // "protection/subdomain checkboxes reset after the service is stopped"). The
    // write side (Main.qml apply*, emitPrefs) already persists the mirror on every
    // change; this is the missing read side. Read-only — never pushes to the service.
    // P2c — derive the containing-folder `file://` URL for
    // the OS hosts file path reported by `root.platformProfile.hostsFilePath`
    // (computed in Rust; QML must not branch on Qt.platform.os). Handles
    // both Windows backslash paths and POSIX forward-slash paths.
    function _hostsFolderUrl(p) {
        if (!p) return ""
        var dir = p.replace(/[\\/][^\\/]*$/, "")
        var fwd = dir.replace(/\\/g, "/")
        if (fwd.charAt(0) === "/") return "file://" + fwd
        return "file:///" + fwd
    }

    /// Route-policy wire keys this panel displays. Every successful live read
    /// copies the ones the reply carried into the display mirror, so the next
    /// service-stopped launch shows the user's real values instead of the QML
    /// literal defaults.
    readonly property var _mirroredRoutePolicyKeys: [
        "leak-protection", "kill-switch-protocols", "include-subdomains",
        "shared-ip-policy", "allow-dns-over-primary", "resolve-hosts-bypass",
        "doh-lockdown-enabled", "doh-lockdown-scope", "kill-switch-strict-shared-ips",
        "auto-rules-mode", "auto-rules-eager-delivery-names",
        "primary-probe-auto", "primary-probe-timeout-ms", "primary-probe-max-targets",
        "primary-probe-repeat-secs",
        "local-networks-auto-accept",
        "short-name-completion", "short-name-suffix",
        "app-rules-take-all-addresses",
        "forwarded-outage",
        "external-address-auto-check"
    ]

    /// Copy the subset of `cur` this panel mirrors into the display mirror.
    /// Absent keys are skipped so a partial reply never records a default as if
    /// the service had reported it.
    function _rememberRoutePolicy(cur) {
        if (!cur || typeof root._rememberServiceValues !== "function") return
        var remembered = {}
        for (var i = 0; i < panel._mirroredRoutePolicyKeys.length; i += 1) {
            var key = panel._mirroredRoutePolicyKeys[i]
            if (cur.hasOwnProperty(key)) remembered[key] = cur[key]
        }
        root._rememberServiceValues("route-policy", remembered)
    }

    /// Same for the shared service-stability config: copy only the `keys` the
    /// reply actually carried into the display mirror.
    function _rememberStability(payload, keys) {
        if (!payload || typeof root._rememberServiceValues !== "function") return
        var remembered = {}
        for (var i = 0; i < keys.length; i += 1) {
            if (payload.hasOwnProperty(keys[i])) remembered[keys[i]] = payload[keys[i]]
        }
        root._rememberServiceValues("stability", remembered)
    }

    /// Read-side namespaces used while no live service snapshot is available.
    /// `parked` = intents the user changed offline (not pushed yet), `mirror` =
    /// what the service last actually reported. Read once per seed pass and
    /// handed to `_offlineRoutePolicyPick` so each key costs no extra parse.
    function _offlineRoutePolicyPick(parked, mirror, key, fallback) {
        if (parked && parked.hasOwnProperty(key))
            return root._routePolicyEffective(parked, key)
        if (mirror && mirror.hasOwnProperty(key))
            return root._routePolicyEffective(mirror, key)
        return fallback
    }

    /// Same precedence for the shared service-stability config: parked intent
    /// first, then the mirror of the service's last reported value, then the
    /// caller's fallback. Values are normalized through `Pure.stabilityEffective`
    /// so the offline seed and the live read agree on shapes.
    function _offlineStabilityPick(parked, mirror, key, fallback) {
        if (parked && parked.hasOwnProperty(key))
            return Pure.stabilityEffective(parked, key)
        if (mirror && mirror.hasOwnProperty(key))
            return Pure.stabilityEffective(mirror, key)
        return fallback
    }

    function _parkedRoutePolicy() {
        return (typeof root._readPendingOffline === "function")
            ? (root._readPendingOffline()["route-policy"] || {}) : {}
    }
    function _mirrorRoutePolicy() {
        return (typeof root._readServiceMirror === "function")
            ? (root._readServiceMirror()["route-policy"] || {}) : {}
    }
    function _parkedStability() {
        return (typeof root._readPendingOffline === "function")
            ? (root._readPendingOffline()["stability"] || {}) : {}
    }

    /// What to DISPLAY for one stability key once the service has answered.
    ///
    /// A live read is the truth about the service — but not about the user. A
    /// switch flipped while the service was down is parked and has not been
    /// delivered yet, so the live value is the OLD one; showing it reads as
    /// "the setting reset itself", and the user flips it again. The parked
    /// intent therefore outranks the live value until delivery clears it —
    /// which the reconnect flow does as soon as the write lands.
    function _livePick(payload, parked, key, live) {
        if (parked && parked.hasOwnProperty(key)) return Pure.stabilityEffective(parked, key)
        return live
    }
    function _mirrorStability() {
        return (typeof root._readServiceMirror === "function")
            ? (root._readServiceMirror()["stability"] || {}) : {}
    }

    function _seedKillSwitchFromPrefs() {
        if (!root.prefs) return
        // The per-key UiPrefs mirrors stay the fallback for the toggles that own
        // one (they double as the service re-seed after a state-DB wipe); a
        // parked intent or the last value the service reported outranks them.
        var parked = _parkedRoutePolicy()
        var mirror = _mirrorRoutePolicy()
        // Every fallback below resolves through the shared wire-field table
        // instead of a literal repeated per panel — a panel default that drifts
        // from the one the request builder sends is how the DNS-over-primary
        // toggle came to display ON while every unrelated policy write pushed
        // `false`.
        panel.leakProtection = _offlineRoutePolicyPick(parked, mirror, "leak-protection",
            root.routePolicyDefault("leak-protection"))
        panel.ksProtocols = _offlineRoutePolicyPick(parked, mirror, "kill-switch-protocols",
            Pure.routePolicyCoerce("kill-switch-protocols", root.prefs.routeKillSwitchProtocols))
        panel.includeSubdomains = _offlineRoutePolicyPick(parked, mirror, "include-subdomains",
            _mirroredBool("include-subdomains", root.prefs.routeIncludeSubdomains))
        panel.sharedIpPolicy = _offlineRoutePolicyPick(parked, mirror, "shared-ip-policy",
            _mirroredString("shared-ip-policy", root.prefs.routeSharedIpPolicy))
        panel.routeMode = _offlineRoutePolicyPick(parked, mirror, "mode",
            _mirroredString("mode", root.prefs.routeBehaviorMode))
        panel.allowDnsOverPrimary = _offlineRoutePolicyPick(parked, mirror,
            "allow-dns-over-primary",
            _mirroredBool("allow-dns-over-primary", root.prefs.routeAllowDnsOverPrimary))
        panel.resolveHostsBypass = _offlineRoutePolicyPick(parked, mirror, "resolve-hosts-bypass",
            _mirroredBool("resolve-hosts-bypass", root.prefs.routeResolveHostsBypass))
        // These have no per-key UiPrefs mirror (the service snapshot is
        // their SSOT), so before the display mirror existed they showed the QML
        // literal default on every service-stopped launch.
        panel.dohLockdownEnabled = _offlineRoutePolicyPick(parked, mirror,
            "doh-lockdown-enabled", root.routePolicyDefault("doh-lockdown-enabled"))
        panel.dohLockdownScope = _offlineRoutePolicyPick(parked, mirror,
            "doh-lockdown-scope", root.routePolicyDefault("doh-lockdown-scope"))
        panel.dohLockdownAuto = _offlineRoutePolicyPick(parked, mirror,
            "doh-lockdown-auto", root.routePolicyDefault("doh-lockdown-auto"))
        // Only the service knows what it decided; nothing is claimed offline.
        panel.dohLockdownEffective = null
        panel.ksStrictSharedIps = _offlineRoutePolicyPick(parked, mirror,
            "kill-switch-strict-shared-ips",
            root.routePolicyDefault("kill-switch-strict-shared-ips"))
        // The one policy key a surface OTHER than this window can change: the
        // tray's "add automatically from now on" writes it straight to the
        // service, and the tray does not (and must not) become a second writer
        // of this window's preferences. So the display mirror can be stale for
        // this key alone, and a stale mirror here is worse than no mirror: it
        // showed "add automatically" to a user who had switched back to
        // "suggest" from the tray, which reads as the setting having ignored
        // him. Offline we therefore show the DECLARED DEFAULT; an intent parked
        // in this window still wins, and the live read on service start
        // replaces both.
        panel.autoRulesMode = (parked && parked.hasOwnProperty("auto-rules-mode"))
            ? root._routePolicyEffective(parked, "auto-rules-mode")
            : root.routePolicyDefault("auto-rules-mode")
        panel.autoRulesEagerDeliveryNames = _offlineRoutePolicyPick(parked, mirror,
            "auto-rules-eager-delivery-names",
            root.routePolicyDefault("auto-rules-eager-delivery-names"))
        panel.primaryProbeAuto = _offlineRoutePolicyPick(parked, mirror,
            "primary-probe-auto", root.routePolicyDefault("primary-probe-auto"))
        panel.primaryProbeTimeoutMs = _offlineRoutePolicyPick(parked, mirror,
            "primary-probe-timeout-ms", root.routePolicyDefault("primary-probe-timeout-ms"))
        panel.primaryProbeMaxTargets = _offlineRoutePolicyPick(parked, mirror,
            "primary-probe-max-targets", root.routePolicyDefault("primary-probe-max-targets"))
        panel.primaryProbeRepeatSecs = _offlineRoutePolicyPick(parked, mirror,
            "primary-probe-repeat-secs", root.routePolicyDefault("primary-probe-repeat-secs"))
        panel.localNetworksAutoAccept = _offlineRoutePolicyPick(parked, mirror,
            "local-networks-auto-accept", root.routePolicyDefault("local-networks-auto-accept"))
        panel.shortNameCompletion = _offlineRoutePolicyPick(parked, mirror,
            "short-name-completion", root.routePolicyDefault("short-name-completion"))
        panel.shortNameSuffix = _offlineRoutePolicyPick(parked, mirror,
            "short-name-suffix", root.routePolicyDefault("short-name-suffix"))
        panel.appRulesTakeAllAddresses = _offlineRoutePolicyPick(parked, mirror,
            "app-rules-take-all-addresses",
            root.routePolicyDefault("app-rules-take-all-addresses"))
        panel.forwardedOutage = _offlineRoutePolicyPick(parked, mirror,
            "forwarded-outage", root.routePolicyDefault("forwarded-outage"))
        panel.externalAddressAutoCheck = _offlineRoutePolicyPick(parked, mirror,
            "external-address-auto-check", root.routePolicyDefault("external-address-auto-check"))
    }

    function _loadKillSwitchPosture() {
        // Persisted intent remains visible while the service cannot confirm it.
        _seedKillSwitchFromPrefs()
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined" || nrrNativeBridge === null
                || typeof nrrNativeBridge.rpcSnapshotInitialGet !== "function") {
            return
        }
        var corr = nrrNativeBridge.rpcSnapshotInitialGet()
        if (!corr) return
        root.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
            if (!ok) return
            if (p && typeof root._noteServicePolicy === "function")
                root._noteServicePolicy(p["route-policy"] || p.routePolicy, p["first-policy"])
            var cur = (p && (p["route-policy"] || p.routePolicy)) || {}
            // Every control reads through the SAME defaults the request builder
            // applies, so a key the reply omits can never render one way here
            // and be sent another way on the next write.
            panel.leakProtection = root._routePolicyEffective(cur, "leak-protection")
            panel.ksProtocols = root._routePolicyEffective(cur, "kill-switch-protocols")
            panel.includeSubdomains = root._routePolicyEffective(cur, "include-subdomains")
            panel.sharedIpPolicy = root._routePolicyEffective(cur, "shared-ip-policy")
            panel.allowDnsOverPrimary = root._routePolicyEffective(cur, "allow-dns-over-primary")
            panel.resolveHostsBypass = root._routePolicyEffective(cur, "resolve-hosts-bypass")
            panel.dohLockdownEnabled = root._routePolicyEffective(cur, "doh-lockdown-enabled")
            panel.dohLockdownScope = root._routePolicyEffective(cur, "doh-lockdown-scope")
            panel.dohLockdownAuto = root._routePolicyEffective(cur, "doh-lockdown-auto")
            panel.dohLockdownEffective = typeof cur["doh-lockdown-effective"] === "boolean"
                ? cur["doh-lockdown-effective"] : null
            panel.ksStrictSharedIps =
                root._routePolicyEffective(cur, "kill-switch-strict-shared-ips")
            panel.autoRulesMode = root._routePolicyEffective(cur, "auto-rules-mode")
            panel.autoRulesEagerDeliveryNames =
                root._routePolicyEffective(cur, "auto-rules-eager-delivery-names")
            panel.primaryProbeAuto = root._routePolicyEffective(cur, "primary-probe-auto")
            panel.primaryProbeTimeoutMs =
                root._routePolicyEffective(cur, "primary-probe-timeout-ms")
            panel.primaryProbeMaxTargets =
                root._routePolicyEffective(cur, "primary-probe-max-targets")
            panel.primaryProbeRepeatSecs =
                root._routePolicyEffective(cur, "primary-probe-repeat-secs")
            panel.localNetworksAutoAccept =
                root._routePolicyEffective(cur, "local-networks-auto-accept")
            panel.shortNameCompletion = root._routePolicyEffective(cur, "short-name-completion")
            panel.shortNameSuffix = root._routePolicyEffective(cur, "short-name-suffix")
            panel.appRulesTakeAllAddresses =
                root._routePolicyEffective(cur, "app-rules-take-all-addresses")
            panel.forwardedOutage = root._routePolicyEffective(cur, "forwarded-outage")
            panel.externalAddressAutoCheck =
                root._routePolicyEffective(cur, "external-address-auto-check")
            panel.routeMode = root._routePolicyEffective(cur, "mode")
            // A live read always wins — and refreshes the display mirror the
            // service-stopped seed reads back. Nothing is sent back: a service
            // that lost the user's settings is offered the restore card.
            panel._rememberRoutePolicy(cur)
        })
    }

    /// Read one boolean UiPrefs mirror, falling back to the wire field's
    /// DECLARED default when the pref predates the field. Keeps every mirror
    /// from restating a default that only the shared table is allowed to own.
    function _mirroredBool(key, raw) {
        return (raw === undefined || raw === null)
            ? root.routePolicyDefault(key) : raw === true
    }
    /// Same for a slug-valued mirror.
    function _mirroredString(key, raw) {
        return String(raw || root.routePolicyDefault(key))
    }
    /// The service refused a write: every control the write named goes back
    /// to the value the service still holds. A checkbox the user clicked no
    /// longer follows its `checked:` binding, so it is set by hand as well;
    /// the combo boxes follow their panel property.
    function _showConfirmedPolicy(confirmed) {
        var fields = {
            "mode": ["routeMode", null],
            "leak-protection": ["leakProtection", null],
            "kill-switch-protocols": ["ksProtocols", null],
            "allow-dns-over-primary": ["allowDnsOverPrimary", allowDnsOverPrimaryCheck],
            "include-subdomains": ["includeSubdomains", includeSubdomainsCheck],
            "shared-ip-policy": ["sharedIpPolicy", null],
            "resolve-hosts-bypass": ["resolveHostsBypass", hostsBypassCheck],
            "doh-lockdown-enabled": ["dohLockdownEnabled", dohEnableCheck],
            "doh-lockdown-auto": ["dohLockdownAuto", dohAutoCheck],
            "doh-lockdown-scope": ["dohLockdownScope", null],
            "kill-switch-strict-shared-ips": ["ksStrictSharedIps", ksStrictSharedCheck],
            "auto-rules-mode": ["autoRulesMode", null],
            "auto-rules-eager-delivery-names": ["autoRulesEagerDeliveryNames", autoRulesEagerCheck],
            "primary-probe-auto": ["primaryProbeAuto", primaryProbeAutoCheck],
            "primary-probe-timeout-ms": ["primaryProbeTimeoutMs", null],
            "primary-probe-max-targets": ["primaryProbeMaxTargets", null],
            "primary-probe-repeat-secs": ["primaryProbeRepeatSecs", null],
            "local-networks-auto-accept": ["localNetworksAutoAccept", localNetworksAutoAcceptCheck],
            "short-name-completion": ["shortNameCompletion", shortNameCheck],
            "short-name-suffix": ["shortNameSuffix", null],
            "app-rules-take-all-addresses": ["appRulesTakeAllAddresses", appRulesTakeAllCheck],
            "forwarded-outage": ["forwardedOutage", null],
            "external-address-auto-check": ["externalAddressAutoCheck", externalAddressAutoBox]
        }
        for (var key in (confirmed || {})) {
            var field = fields[key]
            if (!field) continue
            panel[field[0]] = confirmed[key]
            if (field[1]) field[1].checked = confirmed[key] === true
        }
        panel.dohLockdownEffective = null
    }

    // Read the persisted enforcement mode from the
    // service-stability config (global setting), independent of the per-SID
    // route-policy snapshot above.
    function _loadEnforcementMode() {
        // Seed Mode A/B and the fake-IP toggle FIRST, unconditionally, then let a
        // live config override below. Previously this seed lived only in the
        // bridge-absent branch, so a service-stopped-but-bridge-present launch fell
        // through to the RPC (which fails) and its `if(!ok) return` left the
        // selector at the QML default — same display-reset class as the subdomain toggle.
        // While offline, a parked intent (chosen but not yet pushed) outranks the
        // saved mirror so the panel shows what the user last picked; a successful
        // live read below always wins over both.
        var pendingSt = _parkedStability()
        var mirrorSt = _mirrorStability()
        panel.enforcementMode = _offlineStabilityPick(pendingSt, mirrorSt, "enforcement-mode",
            (root.prefs && root.prefs.routeEnforcementMode === "resolver")
                ? "resolver" : "reactive")
        // Neither of these has a per-key prefs mirror (the stability config is
        // their SSOT), so before the display mirror existed they fell back to the
        // QML default on every service-stopped launch.
        // Falling back to the CURRENT value keeps the historic "leave it alone
        // when nothing is known" behaviour, so the reconnect reload cannot flash
        // an unchecked box before the live reply lands.
        panel.fakeIpEnabled = _offlineStabilityPick(pendingSt, mirrorSt,
            "fake-ip-enabled", panel.fakeIpEnabled)
        panel.fakeIpUdpRelay = _offlineStabilityPick(pendingSt, mirrorSt,
            "fake-ip-udp-relay", panel.fakeIpUdpRelay)
        panel.fakeIpInstantRst = _offlineStabilityPick(pendingSt, mirrorSt,
            "fake-ip-instant-rst", panel.fakeIpInstantRst)
        panel.dnsViaSecondary = _offlineStabilityPick(pendingSt, mirrorSt,
            "dns-via-secondary", panel.dnsViaSecondary)
        panel.dnsFastAnswers = _offlineStabilityPick(pendingSt, mirrorSt,
            "dns-fast-answers", panel.dnsFastAnswers)
        var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
        if (!panel.stabilitySupported || !root.bridgeAvailable || bridge === null
                || typeof bridge.rpcServiceStabilityConfigGet !== "function") {
            return
        }
        var corr = bridge.rpcServiceStabilityConfigGet()
        if (!corr) return
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (!ok) return
            var m = String((payload && payload["enforcement-mode"]) || "reactive")
            var svcMode = (m === "resolver") ? "resolver" : "reactive"
            // Panel open must NEVER mutate service state.
            // The 0717 HW run recorded a user `resolver` write at 09:00:14 followed
            // 3s later by an unintended write back to `reactive`; the culprit was
            // this callback auto-re-pushing the mirror's intent on mount. Per the
            // 0716 design decision the GUI reconciles TO the service's actual value
            // instead of pushing intent — deliberate offline changes ride the
            // dedicated pending-offline dialog, not panel open. So: show
            // the live service mode as the panel override, and make the prefs
            // MIRROR follow the service's actual value (a display seed only, no
            // push).
            // Anything the user changed while the service was down is still in
            // flight; the live reply predates it and must not overwrite the
            // switch they just set.
            var stillParked = panel._parkedStability()
            panel.enforcementMode = panel._livePick(payload, stillParked,
                "enforcement-mode", svcMode)
            // The fake-IP toggle rides the same config row;
            // read it from the same reply instead of firing a second GET.
            panel.fakeIpEnabled = panel._livePick(payload, stillParked,
                "fake-ip-enabled", (payload && payload["fake-ip-enabled"]) === true)
            panel.fakeIpUdpRelay = panel._livePick(payload, stillParked,
                "fake-ip-udp-relay", (payload && payload["fake-ip-udp-relay"]) === true)
            // Defaults ON, so an absent field must read as `true`.
            panel.fakeIpInstantRst = panel._livePick(payload, stillParked,
                "fake-ip-instant-rst", !payload || payload["fake-ip-instant-rst"] !== false)
            panel.dnsViaSecondary = panel._livePick(payload, stillParked,
                "dns-via-secondary", (payload && payload["dns-via-secondary"]) === true)
            panel.dnsFastAnswers = panel._livePick(payload, stillParked,
                "dns-fast-answers", !payload || payload["dns-fast-answers"] !== false)
            // A live read always wins — and refreshes the display mirror the
            // service-stopped seed reads back.
            panel._rememberStability(payload,
                ["enforcement-mode", "fake-ip-enabled", "fake-ip-udp-relay",
                 "fake-ip-instant-rst", "dns-via-secondary", "dns-fast-answers"])
            // The prefs copy of the mode is NOT updated from a read any more.
            // Doing so turned a service default into a user setting: a wiped
            // state DB answered "reactive", the panel wrote that into prefs,
            // and from then on the GUI could not tell the user's choice from
            // the service's default. The user's own choice is recorded where
            // every other service-owned setting records it — in the intent
            // blob, written by `applyServiceStabilityPatch` when the user
            // actually picks a mode. The display mirror above still follows the
            // live value, which is what the service-stopped seed reads back.
        })
    }
    // Re-read ONLY the enforcement mode from the live config and
    // reflect it in the selector. Used after a failed mode push so the GUI
    // never keeps displaying a mode the service is not actually running.
    function _refreshEnforcementModeFromService() {
        var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
        if (!panel.stabilitySupported || !root.bridgeAvailable || bridge === null
                || typeof bridge.rpcServiceStabilityConfigGet !== "function") {
            return
        }
        var corr = bridge.rpcServiceStabilityConfigGet()
        if (!corr) return
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (!ok) return
            var m = String((payload && payload["enforcement-mode"]) || "reactive")
            var stillParked = panel._parkedStability()
            panel.enforcementMode = panel._livePick(payload, stillParked,
                "enforcement-mode", (m === "resolver") ? "resolver" : "reactive")
            // Keep the fake-IP checkbox honest on the same
            // re-sync (used after a failed push of either setting).
            panel.fakeIpEnabled = panel._livePick(payload, stillParked,
                "fake-ip-enabled", (payload && payload["fake-ip-enabled"]) === true)
            panel.fakeIpUdpRelay = panel._livePick(payload, stillParked,
                "fake-ip-udp-relay", (payload && payload["fake-ip-udp-relay"]) === true)
            panel.fakeIpInstantRst = panel._livePick(payload, stillParked,
                "fake-ip-instant-rst", !payload || payload["fake-ip-instant-rst"] !== false)
            panel.dnsViaSecondary = panel._livePick(payload, stillParked,
                "dns-via-secondary", (payload && payload["dns-via-secondary"]) === true)
            panel.dnsFastAnswers = panel._livePick(payload, stillParked,
                "dns-fast-answers", !payload || payload["dns-fast-answers"] !== false)
            panel._rememberStability(payload,
                ["enforcement-mode", "fake-ip-enabled", "fake-ip-udp-relay",
                 "fake-ip-instant-rst", "dns-via-secondary", "dns-fast-answers"])
            // The administrator rule-edit lock rides the same DTO; the window
            // owns it (the Rules section reads it), this panel only draws the
            // switch, so re-sync it from every read that lands here.
            if (typeof root.adoptRuleEditPermission === "function")
                root.adoptRuleEditPermission(payload || {})
            if (allowRuleEditsCheck) allowRuleEditsCheck.checked = root.allowUserRuleEdits
        })
    }

    // Administrator switch: may ordinary users change the routing rules on
    // this machine at all? Machine-wide and elevation-gated, so it rides the
    // same clobber-safe stability writer as its neighbours in this group.
    //
    // Never recorded as a user's intent (`STABILITY_INTENT_EXCLUDED_KEYS`):
    // a replay would resurrect a machine policy out of one user's preferences.
    //
    // This is also the ONLY writer that ever puts `allow-user-rule-edits` in a
    // patch. Every other save reaches the service through a read-modify-write
    // that echoes the field back exactly as it was read, which the service
    // accepts without elevation — that is what keeps an ordinary user able to
    // save unrelated settings while the lock is on.
    function _applyAllowUserRuleEdits(want) {
        var v = (want === true)
        if (typeof root._routingBackendConnected === "function"
                && !root._routingBackendConnected()) {
            // Not parked offline like its neighbours: the write needs an
            // elevated, reachable service, and delivering it later would raise
            // an administrator prompt nobody asked for at that moment.
            allowRuleEditsCheck.checked = root.allowUserRuleEdits
            root.statusLine = root.tr("status.bridge-unavailable",
                "Service bridge not connected.")
            return
        }
        root.applyServiceStabilityPatch({ "allow-user-rule-edits": v },
            function(ok, code, payload) {
                if (ok) {
                    // The service's echo wins over the request, so a write
                    // that reported success without taking effect cannot leave
                    // the switch lying about who may edit the rules.
                    if (typeof root.adoptRuleEditPermission === "function")
                        root.adoptRuleEditPermission(payload || {})
                    allowRuleEditsCheck.checked = root.allowUserRuleEdits
                    root.statusLine = root.allowUserRuleEdits
                        ? root.tr("status.rule-lock-off",
                            "Users can change the routing rules on this computer.")
                        : root.tr("status.rule-lock-on",
                            "Routing rules are locked — only an administrator can change them now.")
                    return
                }
                allowRuleEditsCheck.checked = root.allowUserRuleEdits
                var slug = String(code || "").toLowerCase().replace(/_/g, "-")
                if (slug === "forbidden") {
                    root.statusLine = root.tr("status.rule-lock-needs-admin",
                        "Only an administrator can change this. Approve the administrator prompt and try again.")
                    return
                }
                root.statusLine = root.tr("status.rule-lock-failed",
                    "Could not change who may edit the rules: ")
                    + ((typeof root.ipcErrorLabel === "function")
                        ? root.ipcErrorLabel(slug) : slug)
            }, "admin:allow-user-rule-edits")
    }
    // Read-modify-write the WHOLE service-stability config, mutating ONLY
    // enforcement-mode, so the diagnostics/stability fields are preserved (Set
    // is a full-config write — omitting any field resets it to its default).
    function _applyEnforcementMode(slug) {
        var want = (String(slug) === "resolver") ? "resolver" : "reactive"
        // Service stopped: park the intent and offer
        // it on reconnect instead of firing a stability patch that would fail.
        if (typeof root._routingBackendConnected === "function"
                && !root._routingBackendConnected()) {
            // The mirror write belongs ONLY to the offline branch:
            // here it is the display seed for the parked intent. A failed/timed-out
            // connected push must never leave the mirror holding a mode the service
            // never accepted, so the connected path (below) writes the mirror only
            // on success.
            if (root.prefs) { root.prefs.routeEnforcementMode = want; root.emitPrefs() }
            root._recordOfflineRoutingIntent("stability", "enforcement-mode", want)
            // Reflect the parked choice at once so the selector does not snap
            // back and the Mode-B-only fake-IP row becomes reachable offline.
            panel.enforcementMode = want
            return
        }
        // One clobber-safe writer: merges ONLY enforcement-mode
        // into the current config (preserving the Diagnostics-owned fields).
        root.applyServiceStabilityPatch({ "enforcement-mode": want }, function(ok, code) {
            if (ok) {
                // Persist the mirror only after the service accepts
                // the push, so a failed push leaves no stale intent behind.
                if (root.prefs) { root.prefs.routeEnforcementMode = want; root.emitPrefs() }
                panel.enforcementMode = want
                root.statusLine = (want === "resolver")
                    ? root.tr("status.enforcement-mode-resolver",
                        "Routing method: local DNS resolver. Applied — the resolver is now active.")
                    : root.tr("status.enforcement-mode-reactive",
                        "Routing method: watching system DNS. Applied — the local DNS resolver is off.")
                return
            }
            if (code === "uac-declined") {
                root.statusLine = root.tr("status.enforcement-mode-uac-declined",
                    "Administrator approval was declined; the mode was not changed.")
            } else {
                root.statusLine = root.tr("status.enforcement-mode-failed",
                    "Could not update the enforcement mode: ")
                    + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(code) : code)
            }
            // A failed push must never leave the selector showing a
            // mode the service is not running (the 0714 GUI-said-B/service-ran-A
            // desync). Re-sync the selector from the live config.
            panel._refreshEnforcementModeFromService()
        }, "user:enforcement-mode")
    }

    // Read-modify-write the WHOLE service-stability
    // config, mutating ONLY fake-ip-enabled (Set is a full-config write —
    // omitting any field resets it to its default). Global, admin-gated.
    function _applyFakeIpEnabled(want) {
        var v = (want === true)
        // Service stopped: park + offer on reconnect (mirror _applyEnforcementMode).
        // Reflect the choice locally at once; the push rides the pending dialog.
        if (typeof root._routingBackendConnected === "function"
                && !root._routingBackendConnected()) {
            panel.fakeIpEnabled = v
            root._recordOfflineRoutingIntent("stability", "fake-ip-enabled", v)
            return
        }
        root.applyServiceStabilityPatch({ "fake-ip-enabled": v }, function(ok, code, payload) {
            if (ok) {
                // Trust the value the service echoes back, not the request: a
                // write that reports success while the service kept the old
                // state must not leave the checkbox lying (the  run
                // ended with the GUI showing fake-IP off and the relay still
                // carrying every flow).
                if (payload && payload["fake-ip-enabled"] !== undefined
                        && (payload["fake-ip-enabled"] === true) !== v) {
                    panel._refreshEnforcementModeFromService()
                    root.statusLine = root.tr("status.setting-not-applied",
                        "The background service did not apply this change — the switch "
                        + "was reset to what the service actually holds.")
                    return
                }
                panel.fakeIpEnabled = v
                if (typeof root.requestFakeIpAdviceRefresh === "function")
                    root.requestFakeIpAdviceRefresh()
                root.statusLine = v
                    ? root.tr("status.fake-ip-on",
                        "Virtual-address routing (fake-IP) is on.")
                    : root.tr("status.fake-ip-off",
                        "Virtual-address routing (fake-IP) is off.")
                return
            }
            root.statusLine = root.tr("status.fake-ip-failed",
                "Could not change the fake-IP setting: ")
                + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(code) : code)
            // Same discipline as the enforcement-mode selector: A
            // failed push must never leave the checkbox showing a state the
            // service does not hold — re-sync from the live config.
            panel._refreshEnforcementModeFromService()
        }, "user:fake-ip-enabled")
    }

    // Read-modify-write the WHOLE service-stability
    // config, mutating ONLY fake-ip-udp-relay (Set is a full-config write —
    // omitting any field resets it to its default). Global, admin-gated. Same
    // offline-park discipline as the fake-IP toggle.
    function _applyFakeIpUdpRelay(want) {
        var v = (want === true)
        if (typeof root._routingBackendConnected === "function"
                && !root._routingBackendConnected()) {
            panel.fakeIpUdpRelay = v
            root._recordOfflineRoutingIntent("stability", "fake-ip-udp-relay", v)
            return
        }
        root.applyServiceStabilityPatch({ "fake-ip-udp-relay": v }, function(ok, code, payload) {
            if (ok) {
                // Trust the value the service echoes back, not the request —
                // same discipline as the fake-IP toggle.
                if (payload && payload["fake-ip-udp-relay"] !== undefined
                        && (payload["fake-ip-udp-relay"] === true) !== v) {
                    panel._refreshEnforcementModeFromService()
                    root.statusLine = root.tr("status.setting-not-applied",
                        "The background service did not apply this change — the switch "
                        + "was reset to what the service actually holds.")
                    return
                }
                panel.fakeIpUdpRelay = v
                root.statusLine = v
                    ? root.tr("status.fake-ip-udp-relay-on",
                        "Fake-IP UDP relay is on.")
                    : root.tr("status.fake-ip-udp-relay-off",
                        "Fake-IP UDP relay is off — QUIC falls back to TCP.")
                return
            }
            root.statusLine = root.tr("status.fake-ip-udp-relay-failed",
                "Could not change the fake-IP UDP relay setting: ")
                + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(code) : code)
            // A failed push must never leave the checkbox showing a state the
            // service does not hold - re-sync from the live config.
            panel._refreshEnforcementModeFromService()
        }, "user:fake-ip-udp-relay")
    }

    // Read-modify-write the WHOLE service-stability
    // config, mutating ONLY fake-ip-instant-rst (Set is a full-config write —
    // omitting any field resets it to its default). Global, admin-gated. Same
    // offline-park discipline as the fake-IP toggle. Unlike fake-ip-udp-relay,
    // this toggle changes only dial-path behaviour in the relay — no WFP
    // filter set changes — so there is nothing more to re-sync here beyond the
    // usual failed-push safety net.
    function _applyFakeIpInstantRst(want) {
        var v = (want === true)
        if (typeof root._routingBackendConnected === "function"
                && !root._routingBackendConnected()) {
            panel.fakeIpInstantRst = v
            root._recordOfflineRoutingIntent("stability", "fake-ip-instant-rst", v)
            return
        }
        root.applyServiceStabilityPatch({ "fake-ip-instant-rst": v }, function(ok, code, payload) {
            if (ok) {
                // Trust the value the service echoes back, not the request —
                // same discipline as the fake-IP toggle.
                if (payload && payload["fake-ip-instant-rst"] !== undefined
                        && (payload["fake-ip-instant-rst"] === true) !== v) {
                    panel._refreshEnforcementModeFromService()
                    root.statusLine = root.tr("status.setting-not-applied",
                        "The background service did not apply this change — the switch "
                        + "was reset to what the service actually holds.")
                    return
                }
                panel.fakeIpInstantRst = v
                root.statusLine = v
                    ? root.tr("status.fake-ip-instant-rst-on",
                        "Instant reset for the additional connection is on.")
                    : root.tr("status.fake-ip-instant-rst-off",
                        "Instant reset is off — connections are held briefly instead of resetting.")
                return
            }
            root.statusLine = root.tr("status.fake-ip-instant-rst-failed",
                "Could not change the instant-reset setting: ")
                + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(code) : code)
            // A failed push must never leave the checkbox showing a state the
            // service does not hold - re-sync from the live config.
            panel._refreshEnforcementModeFromService()
        }, "user:fake-ip-instant-rst")
    }

    // Read-modify-write the WHOLE service-stability config, mutating ONLY
    // dns-via-secondary (Set is a full-config write - omitting any field resets
    // it to its default). Global, admin-gated. Same offline-park discipline as
    // the fake-IP toggle.
    function _applyDnsViaSecondary(want) {
        var v = (want === true)
        if (typeof root._routingBackendConnected === "function"
                && !root._routingBackendConnected()) {
            panel.dnsViaSecondary = v
            root._recordOfflineRoutingIntent("stability", "dns-via-secondary", v)
            return
        }
        root.applyServiceStabilityPatch({ "dns-via-secondary": v }, function(ok, code, payload) {
            if (ok) {
                // Same echo check as the fake-IP toggle: the service's own
                // value wins over the request.
                if (payload && payload["dns-via-secondary"] !== undefined
                        && (payload["dns-via-secondary"] === true) !== v) {
                    panel._refreshEnforcementModeFromService()
                    root.statusLine = root.tr("status.setting-not-applied",
                        "The background service did not apply this change — the switch "
                        + "was reset to what the service actually holds.")
                    return
                }
                panel.dnsViaSecondary = v
                root.statusLine = v
                    ? root.tr("status.dns-via-secondary-on",
                        "NetRuleRouter's own lookups now go through the tunnel.")
                    : root.tr("status.dns-via-secondary-off",
                        "Only the names in your rules for the additional connection go through the tunnel now.")
                return
            }
            root.statusLine = root.tr("status.dns-via-secondary-failed",
                "Could not change where DNS goes: ")
                + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(code) : code)
            // A failed push must never leave the checkbox showing a state the
            // service does not hold - re-sync from the live config.
            panel._refreshEnforcementModeFromService()
        }, "user:dns-via-secondary")
    }

    // Read-modify-write the WHOLE service-stability config, mutating ONLY
    // dns-fast-answers (Set is a full-config write - omitting any field resets
    // it to its default). Global, admin-gated. Same offline-park discipline as
    // the DNS-over-secondary toggle.
    function _applyDnsFastAnswers(want) {
        var v = (want === true)
        if (typeof root._routingBackendConnected === "function"
                && !root._routingBackendConnected()) {
            panel.dnsFastAnswers = v
            root._recordOfflineRoutingIntent("stability", "dns-fast-answers", v)
            return
        }
        root.applyServiceStabilityPatch({ "dns-fast-answers": v }, function(ok, code, payload) {
            if (ok) {
                // Same echo check as the neighbouring toggles: the service's own
                // value wins over the request. Absent means the default, ON.
                if (payload && payload["dns-fast-answers"] !== undefined
                        && (payload["dns-fast-answers"] !== false) !== v) {
                    panel._refreshEnforcementModeFromService()
                    root.statusLine = root.tr("status.setting-not-applied",
                        "The background service did not apply this change — the switch "
                        + "was reset to what the service actually holds.")
                    return
                }
                panel.dnsFastAnswers = v
                root.statusLine = v
                    ? root.tr("status.dns-fast-answers-on",
                        "Fast DNS answers are on.")
                    : root.tr("status.dns-fast-answers-off",
                        "Fast DNS answers are off — every answer waits for route protection.")
                return
            }
            root.statusLine = root.tr("status.dns-fast-answers-failed",
                "Could not change the fast DNS answers setting: ")
                + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(code) : code)
            // A failed push must never leave the checkbox showing a state the
            // service does not hold - re-sync from the live config.
            panel._refreshEnforcementModeFromService()
        }, "user:dns-fast-answers")
    }

    // One-shot driver-status probe for the fake-IP group.
    // Reuses the third-party components report, whose verdict comes from the
    // SAME loader/signature check that gates the driver at runtime — this line
    // can never disagree with what enabling the feature would actually do. A
    // build that ships no driver binary (Linux/macOS: kernel TUN is native)
    // reports "none" and the line hides.
    function _loadFakeIpDriverStatus() {
        var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
        if (!root.bridgeAvailable || bridge === null
                || typeof bridge.rpcThirdPartyComponentsList !== "function") {
            return
        }
        var corr = bridge.rpcThirdPartyComponentsList()
        if (!corr) return
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (!ok) return
            var list = (payload && payload.components) || []
            for (var i = 0; i < list.length; i += 1) {
                if (String(list[i].key) === "wintun") {
                    panel.fakeIpDriverVerdict = String(list[i].verdict || "")
                    return
                }
            }
            panel.fakeIpDriverVerdict = "none"
        })
    }

    // Human label for the driver verdict — reuses the third-party dialog's
    // verdict vocabulary (one wording per concept across the app).
    function _fakeIpDriverVerdictLabel() {
        if (panel.fakeIpDriverVerdict === "genuine")
            return root.tr("dialog.third-party.verdict-genuine", "Genuine")
        if (panel.fakeIpDriverVerdict === "untrusted")
            return root.tr("dialog.third-party.verdict-untrusted", "Does not match")
        return root.tr("dialog.third-party.verdict-missing", "Not installed")
    }

    // Track 1 Chunk 4 — is `secs` one of the dropdown presets?
    function _isLivenessPreset(secs) {
        return secs === 10 || secs === 30 || secs === 60
            || secs === 90 || secs === 120 || secs === 240
    }

    // Track 1 Chunk 4 — read the persisted secondary-liveness-window from the
    // service-stability config (global setting), independent of the per-SID
    // route-policy snapshot. Mirrors `_loadEnforcementMode`.
    function _loadLivenessWindow() {
        // Seed the liveness window FIRST, unconditionally (same
        // service-stopped-but-bridge-present gap as Mode A/B): a parked intent
        // outranks the display mirror, which outranks the per-key prefs mirror.
        var prefsSecs = 0
        if (root.prefs && root.prefs.routeLivenessWindowSecs !== undefined) {
            var s = root.prefs.routeLivenessWindowSecs | 0
            prefsSecs = (s === 0) ? 0 : Math.max(5, Math.min(3600, s))
        }
        panel.livenessWindowSecs = _offlineStabilityPick(_parkedStability(), _mirrorStability(),
            "secondary-liveness-window-secs", prefsSecs)
        var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
        if (!panel.stabilitySupported || !root.bridgeAvailable || bridge === null
                || typeof bridge.rpcServiceStabilityConfigGet !== "function") {
            return
        }
        var corr = bridge.rpcServiceStabilityConfigGet()
        if (!corr) return
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (!ok) return
            var raw = (payload && payload["secondary-liveness-window-secs"])
            var svc = (raw === undefined || raw === null) ? 0 : (raw | 0)
            svc = (svc === 0) ? 0 : Math.max(5, Math.min(3600, svc))
            // A live read always wins — and refreshes the display mirror.
            panel._rememberStability(payload, ["secondary-liveness-window-secs"])
            // No push-back from here: a remembered value that differs is shown
            // by the divergence line and applied only by the user.
            panel.livenessWindowSecs = svc
        })
    }
    // Read-modify-write the WHOLE service-stability config, mutating ONLY
    // secondary-liveness-window-secs, so the other stability fields are
    // preserved (Set is a full-config write). Mirrors `_applyEnforcementMode`.
    function _applyLivenessWindow(secs) {
        var want = (secs | 0)
        want = (want === 0) ? 0 : Math.max(5, Math.min(3600, want))
        panel.livenessWindowSecs = want
        // Persist locally first, independent of the service RPC, so the choice
        // survives a service-DB wipe / offline toggle and is re-seeded on
        // reconnect (see `_applyEnforcementMode`).
        if (root.prefs) { root.prefs.routeLivenessWindowSecs = want; root.emitPrefs() }
        // Service stopped: park + offer on reconnect.
        if (typeof root._routingBackendConnected === "function"
                && !root._routingBackendConnected()) {
            root._recordOfflineRoutingIntent("stability", "secondary-liveness-window-secs", want)
            return
        }
        // One clobber-safe writer: merges ONLY the liveness window
        // into the current config (preserving the other stability fields).
        root.applyServiceStabilityPatch(
            { "secondary-liveness-window-secs": want }, function(ok, code) {
            if (ok) {
                root.statusLine = (want === 0)
                    ? root.tr("status.liveness-window-disabled",
                        "Additional tunnel liveness probe disabled.")
                    : root.tr("status.liveness-window-set",
                        "Additional tunnel liveness window updated. Takes effect after the background service restarts.")
            } else if (code === "uac-declined") {
                root.statusLine = root.tr("status.liveness-window-uac-declined",
                    "Administrator approval was declined; the liveness window was not changed.")
            } else {
                root.statusLine = root.tr("status.liveness-window-failed",
                    "Could not update the liveness window: ")
                    + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(code) : code)
            }
        }, "user:liveness-window")
    }

    // Read the relocated machine-wide routing policy
    // (rule-scope + stop-policy) from the service-stability config on mount.
    function _loadStopScope() {
        // Seed FIRST, unconditionally: these two had no offline source at all,
        // so a service-stopped launch always drew the QML literal defaults.
        var parkedSt = _parkedStability()
        var mirrorSt = _mirrorStability()
        panel.ruleScopeServiceDriven = _offlineStabilityPick(parkedSt, mirrorSt,
            "rule-scope-service-driven", panel.ruleScopeServiceDriven)
        panel.routingStopPolicy = _offlineStabilityPick(parkedSt, mirrorSt,
            "routing-stop-policy", panel.routingStopPolicy)
        var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
        if (!panel.stabilitySupported || !root.bridgeAvailable || bridge === null
                || typeof bridge.rpcServiceStabilityConfigGet !== "function")
            return
        var corr = bridge.rpcServiceStabilityConfigGet()
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (!ok || !payload) return
            var rs = payload["rule-scope-service-driven"]
            panel.ruleScopeServiceDriven = (rs === undefined) ? true : !!rs
            panel.routingStopPolicy =
                (String(payload["routing-stop-policy"]) === "persist") ? "persist" : "teardown"
            // A live read always wins — and refreshes the display mirror.
            panel._rememberStability(payload,
                ["rule-scope-service-driven", "routing-stop-policy"])
        })
    }
    // Apply-on-change through the shared clobber-safe merge writer, like
    // enforcement-mode / liveness-window (no draft/Save flow here).
    function _applyRuleScope(serviceDriven) {
        panel.ruleScopeServiceDriven = serviceDriven
        // Service stopped: park + offer on reconnect.
        if (typeof root._routingBackendConnected === "function"
                && !root._routingBackendConnected()) {
            root._recordOfflineRoutingIntent("stability", "rule-scope-service-driven", serviceDriven)
            return
        }
        root.applyServiceStabilityPatch(
            { "rule-scope-service-driven": serviceDriven }, function(ok, code) {
            if (ok) {
                root.statusLine = root.tr("status.system-routing-set",
                    "System-level routing setting updated.")
            } else if (code === "uac-declined") {
                root.statusLine = root.tr("status.route-policy-uac-declined",
                    "Administrator approval was declined; the setting was not changed.")
            } else {
                root.statusLine = root.tr("status.system-routing-failed",
                    "Could not update the setting: ")
                    + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(code) : code)
            }
        }, "user:rule-scope")
    }
    function _applyStopPolicy(persist) {
        var want = persist ? "persist" : "teardown"
        panel.routingStopPolicy = want
        // Service stopped: park + offer on reconnect.
        if (typeof root._routingBackendConnected === "function"
                && !root._routingBackendConnected()) {
            root._recordOfflineRoutingIntent("stability", "routing-stop-policy", want)
            return
        }
        root.applyServiceStabilityPatch(
            { "routing-stop-policy": want }, function(ok, code) {
            if (ok) {
                root.statusLine = root.tr("status.system-routing-set",
                    "System-level routing setting updated.")
            } else if (code === "uac-declined") {
                root.statusLine = root.tr("status.route-policy-uac-declined",
                    "Administrator approval was declined; the setting was not changed.")
            } else {
                root.statusLine = root.tr("status.system-routing-failed",
                    "Could not update the setting: ")
                    + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(code) : code)
            }
        }, "user:stop-policy")
    }

    // Backend-connected edge tracker. The one-shot loaders in
    // Component.onCompleted silently no-op (or read the mock) when the panel is
    // built while the service is down; without a reload on the reconnect edge
    // the panel keeps showing offline defaults forever — e.g. the fake-IP
    // checkbox stuck unchecked while the service actually runs with fake-IP on.
    property bool _backendWasConnected: false

    function _reloadServiceBackedControls() {
        _loadKillSwitchPosture(); _loadEnforcementMode()
        _loadLivenessWindow(); _loadStopScope()
        _loadFakeIpDriverStatus(); loadLocalNetworks()
        localSuffixesGroup._load()
        // Unsaved resolver edits are kept; only a list that never arrived is asked again.
        if (dohLockdownGroup._dohLoadFailed && root.routingDohEditorExpanded)
            dohLockdownGroup._dohLoad()
    }

    // Starts from the start-up context; every visit asks the launcher again, so
    // a mapping added or removed under a running window shows here.
    property bool hostsFileHasEntries: !root.platformProfile
        || root.platformProfile.hostsFileHasEntries !== false

    function _reloadHostsFileState() {
        var corr = root.rpc.rpcHostsFileHasEntries()
        if (!corr || corr === "") return
        root.rpc.registerRpcCallback(corr, function(ok, payload) {
            if (ok && payload && typeof payload.hasEntries === "boolean")
                panel.hostsFileHasEntries = payload.hasEntries
        })
    }

    Component.onCompleted: {
        _reloadServiceBackedControls()
        _reloadHostsFileState()
        panel._backendWasConnected = (typeof root._routingBackendConnected === "function")
            && root._routingBackendConnected()
        // Built lazily: a request made before this category first opened is
        // already waiting on the window.
        _takeFocusRequest()
    }

    // ── Pointed at from elsewhere (the tray's "Open settings") ──
    //
    // A block notice names a program and an address; the switch that caused
    // it lives here. The request scrolls to that switch, outlines it for a few
    // seconds and puts the story next to it. The context is text to show and
    // nothing else: no field of it reaches a setter.

    /// Focus id whose banner is up, "" when none.
    property string _focusId: ""
    property bool _focusFromSearch: false
    property var _focusContext: ({})
    /// Focus id whose outline is lit; cleared by the timer, the banner stays.
    property string _focusHighlightId: ""
    property int _focusSerialHandled: 0
    property int _focusScrollPasses: 0

    function _focusTarget(id) {
        if (id === "doh-lockdown") return dohEnableCheck
        if (id === "leak-protection") return leakProtectionChoice
        if (id === "forwarded-traffic") return forwardedAsComputerRadio
        return null
    }
    function _focusBanner(id) {
        if (id === "doh-lockdown") return dohFocusBanner
        if (id === "leak-protection") return leakFocusBanner
        if (id === "forwarded-traffic") return forwardedGroup
        return null
    }

    /// Keep strings, bound the lists: this arrived from another process.
    function _plainFocusContext(raw) {
        var c = raw || {}
        var strings = function(list, cap) {
            var out = []
            for (var i = 0; list && i < list.length && out.length < cap; i += 1) {
                var v = (list[i] === undefined || list[i] === null) ? "" : String(list[i]).trim()
                if (v !== "") out.push(v.length > 255 ? v.slice(0, 254) + "…" : v)
            }
            return out
        }
        return {
            apps: strings(c.apps, 3),
            addresses: strings(c.addresses, 5),
            more: Math.max(0, Math.min(10000, Math.floor(Number(c.more) || 0)))
        }
    }

    function _takeFocusRequest() {
        var request = root.settingsFocusRequest || {}
        var serial = Number(request.serial || 0)
        if (serial === 0 || serial === panel._focusSerialHandled) return
        panel._focusSerialHandled = serial
        // A later search request supersedes any pending focus from this panel,
        // even if the new target is handled by the shared settings navigator.
        focusScrollTimer.stop()
        if (root.section !== "settings" || root.settingsCategory !== "routing") return
        var id = String(request.id || "")
        if (panel._focusTarget(id) === null) {
            console.log("RoutingSettings: unknown focus id ignored:", id)
            return
        }
        panel._focusContext = panel._plainFocusContext(request.context)
        panel._focusFromSearch = request.context && request.context.search === true
        panel._focusId = id
        panel._focusHighlightId = id
        focusHighlightTimer.restart()
        panel._focusScrollPasses = 0
        focusScrollTimer.restart()
    }

    function _focusHeadline() {
        var apps = panel._focusContext.apps || []
        return root.tr("settings.routing.focus.blocked", "Just blocked: {apps}.")
            .replace("{apps}", apps.length > 0
                ? Pure.displayTextList(apps).join(", ")
                : root.tr("notifications.block-notice.app-unknown", "unknown application"))
    }
    function _focusDetails() {
        var addresses = panel._focusContext.addresses || []
        if (addresses.length === 0) return ""
        var list = Pure.displayTextList(addresses).join(", ")
        var more = Number(panel._focusContext.more || 0)
        if (more > 0) {
            list += ", " + root.tr("notifications.block-notice.backlog.more", "and {count} more")
                .replace("{count}", String(more))
        }
        return root.tr("notifications.block-notice.backlog.destinations", "Destinations: {list}.")
            .replace("{list}", list)
    }

    /// The layout of a lazily built page settles over a few frames, so the
    /// scroll is re-aimed a couple of times rather than trusted once.
    function _scrollToFocus() {
        var target = panel._focusTarget(panel._focusId)
        var banner = panel._focusBanner(panel._focusId)
        if (target === null || banner === null) return
        // The enclosing Flickable is the Settings pane's; found by shape, so
        // this page does not have to know how the pane is built.
        var flick = null
        for (var p = panel.parent; p; p = p.parent) {
            if (p["flickableDirection"] !== undefined && p["contentItem"] !== undefined) {
                flick = p
                break
            }
        }
        if (flick !== null) {
            var at = (panel._focusFromSearch ? target : banner).mapToItem(flick["contentItem"], 0, 0)
            var maxY = Math.max(0, flick["contentHeight"] - flick.height)
            flick["contentY"] = Math.max(0, Math.min(at.y - root.uiTheme.spacingLg, maxY))
        }
        // Keyboard users land on the switch itself, focus ring and all.
        if (panel._focusScrollPasses === 0) target.forceActiveFocus()
    }

    Timer {
        id: focusScrollTimer
        interval: 200
        repeat: true
        onTriggered: {
            if (root.section !== "settings" || root.settingsCategory !== "routing") {
                stop()
                return
            }
            panel._scrollToFocus()
            panel._focusScrollPasses += 1
            if (panel._focusScrollPasses >= 3) stop()
        }
    }
    Timer {
        id: focusHighlightTimer
        interval: 4000
        repeat: false
        onTriggered: panel._focusHighlightId = ""
    }
    Connections {
        target: root
        function onSettingsFocusRequestChanged() { panel._takeFocusRequest() }
    }

    // Re-read on every visit. The panel is built once and kept alive, so a
    // policy the user changed ELSEWHERE — the tray toast flips
    // `auto-rules-mode`, another window applies something — left this showing
    // the value from mount time until the next reconnect. Opening the page is
    // the moment its answer has to be current.
    onVisibleChanged: if (visible) { _reloadServiceBackedControls(); _reloadHostsFileState() }

    // After the offline pending-changes dialog applies
    // or discards, re-load every control from the (now updated) service so the
    // panel never keeps showing a value the dialog just changed. The same
    // reload runs on every disconnected→connected edge (cold start on the mock
    // backend, service reinstall mid-session).
    // A refused write (a declined prompt, most often) puts the controls back
    // to what the service kept; the status line says why.
    Connections {
        target: root ? root.routePolicyController : null
        function onPolicyWriteRefused(confirmed) { panel._showConfirmedPolicy(confirmed) }
    }
    Connections {
        target: root
        function onOfflinePendingApplied() {
            _loadKillSwitchPosture(); _loadEnforcementMode()
            _loadLivenessWindow(); _loadStopScope()
        }
        function onBackendStatusChanged() {
            var connected = (typeof root._routingBackendConnected === "function")
                && root._routingBackendConnected()
            if (connected && !panel._backendWasConnected)
                panel._reloadServiceBackedControls()
            if (!connected) panel.dohLockdownEffective = null
            panel._backendWasConnected = connected
        }
        // A recorded choice may just have been applied to the service; re-read,
        // or the panel keeps showing the value it held a moment ago.
        function onServiceIntentReplayed() {
            panel._reloadServiceBackedControls()
        }
        function onPushGapReread() {
            panel._reloadServiceBackedControls()
        }
    }

    GroupBox {
        id: pauseGroup
        title: root.tr("settings.routing.pause.title", "Turning rules on and off")
        Layout.fillWidth: true

        readonly property bool paused: (root.uiRevision >= 0)
            ? (root.routingState.routingPaused === true) : false
        readonly property bool trayActive: (root.uiRevision >= 0)
            ? (root.routingState.trayActive !== false) : true
        readonly property string pausedAt: (root.uiRevision >= 0)
            ? String(root.routingState.routingPausedAt || "") : ""
        /// When a timed pause ends, as "12 min left" / "until restart"; "" for
        /// a pause that lasts until the user resumes.
        property double nowMs: Date.now()
        readonly property string leftText: {
            if (root.uiRevision < 0 || !paused) return ""
            if (root.routingState.routingPauseUntilRestart === true)
                return root.tr("routing.pause.until-restart", "until restart")
            var at = Number(root.routingState.routingPauseResumesAtMs)
            if (!(at >= 0)) return ""
            var left = Rules.overrideRemaining(at, nowMs)
            return root.tr("rules.override.left." + left.kind, left.kind)
                .replace("{count}", String(left.count))
        }
        Timer {
            interval: 30000
            repeat: true
            running: pauseGroup.paused
            onTriggered: pauseGroup.nowMs = Date.now()
        }

        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            RowLayout {
                Layout.fillWidth: true
                spacing: root.uiTheme.spacingSm

                Rectangle {
                    Layout.preferredWidth: 10
                    Layout.preferredHeight: 10
                    radius: 5
                    color: pauseGroup.paused
                        ? root.uiTheme.colorWarning
                        : root.uiTheme.colorSuccess
                }
                Label {
                    Layout.fillWidth: true
                    color: root.textColor
                    text: pauseGroup.paused
                        ? root.tr("settings.routing.pause.status-paused", "Rules are off")
                            + (pauseGroup.leftText !== "" ? " · " + pauseGroup.leftText : "")
                        : root.tr("settings.routing.pause.status-active", "Rules are on")
                }
                ThemedComboBox {
                    id: pauseTermCombo
                    theme: root.uiTheme
                    visible: !pauseGroup.paused
                    readonly property var terms: ["fifteen-minutes", "one-hour", "four-hours",
                        "until-restart", "until-resumed"]
                    model: terms
                    currentIndex: terms.length - 1
                    labelResolver: function(item) {
                        return root.tr("dialog.safe-disable.term." + item, String(item))
                    }
                    displayText: root.uiRevision >= 0 && currentIndex >= 0
                        ? root.tr("dialog.safe-disable.term." + terms[currentIndex], terms[currentIndex])
                        : ""
                    Accessible.name: root.uiRevision >= 0
                        ? root.tr("dialog.safe-disable.term-label", "Turn rules back on") : ""
                }
                ThemedButton {
                    property string searchTargetId: "action.rules-pause"
                    theme: root.uiTheme
                    text: pauseGroup.paused
                        ? root.tr("settings.routing.pause.action-enable", "Turn rules on")
                        : root.tr("settings.routing.pause.action-disable", "Turn off rules")
                    onClicked: pauseGroup.paused
                        ? root.setRoutingPauseEnabled(false, "")
                        : root.pauseRoutingFor(pauseTermCombo.terms[pauseTermCombo.currentIndex], "")
                }
            }

            Label {
                Layout.fillWidth: true
                visible: pauseGroup.paused && pauseGroup.pausedAt !== ""
                color: root.mutedTextColor
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.pause.paused-since",
                    "Off since {timestamp}")
                    .replace("{timestamp}", Pure.formatTimestamp(Date.parse(pauseGroup.pausedAt)))
            }

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: !pauseGroup.trayActive
                color: root.uiTheme.colorWarning
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.pause.no-tray-warning",
                    "The tray icon is not running. Rules work only while it is running.")
            }

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.pause.persistence-hint",
                    "Rules are turned off for the time chosen under “Turn rules back on”, then they come back on their own. With “When I turn them back on” they stay off until you turn them on.")
            }
        }
    }

    // Default route for traffic that matches NO rule, written to the service
    // per-SID policy. Mirrors the selector on the Interfaces & Routes screen;
    // both stay in sync through `prefs.routeBehaviorMode`.
    GroupBox {
        id: defaultRouteGroup
        title: root.tr("settings.routing.default-route.title",
            "Where everything else goes")
        Layout.fillWidth: true
        visible: root.behaviorModeModel && root.behaviorModeModel.count > 0
        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.default-route.description",
                    "Where traffic that matches no rule goes. Rules always take priority.")
            }
            ThemedComboBox {
                id: defaultRouteCombo
                property string searchTargetId: "setting.settings.routing.default-route.title"
                accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.default-route.title", "Where everything else goes") : ""
                theme: root.uiTheme
                Layout.preferredWidth: root.uiRevision >= 0
                    ? root.comboFitWidth(defaultRouteCombo, root.behaviorModeModel, "id",
                        function(item) { return root.behaviorModeLabel(item.id) }, 380)
                    : 380
                Layout.maximumWidth: parent.width
                model: root.behaviorModeModel
                textRole: "id"
                labelResolver: function(item) {
                    return item ? root.behaviorModeLabel(item.id) : ""
                }
                popup.width: root.comboPopupWidth(defaultRouteCombo, root.behaviorModeModel,
                    "id", function(item) { return root.behaviorModeLabel(item.id) })
                function _syncFromState() {
                    var want = String(panel.routeMode || root.prefs.routeBehaviorMode || "prefer-primary")
                    var idx = 0
                    for (var i = 0; i < root.behaviorModeModel.count; i += 1) {
                        if (String(root.behaviorModeModel.get(i).id) === want) { idx = i; break }
                    }
                    currentIndex = idx
                    if (currentIndex >= 0 && currentIndex < root.behaviorModeModel.count)
                        displayText = root.behaviorModeLabel(root.behaviorModeModel.get(currentIndex).id)
                }
                Component.onCompleted: _syncFromState()
                Connections {
                    target: panel
                    function onRouteModeChanged() { defaultRouteCombo._syncFromState() }
                }
                onActivated: panel._chooseDefaultRoute(
                    String(root.behaviorModeModel.get(currentIndex).id))
                Connections {
                    target: root
                    function onUiRevisionChanged() {
                        if (defaultRouteCombo.currentIndex >= 0
                                && defaultRouteCombo.currentIndex < root.behaviorModeModel.count)
                            defaultRouteCombo.displayText = root.behaviorModeLabel(
                                root.behaviorModeModel.get(defaultRouteCombo.currentIndex).id)
                    }
                }
            }
            // "Show details" / "Hide details" disclosure for the
            // default-route explainer prose (like the leak-protection group's
            // `routingKsDetailsExpanded` collapse). Keeps the selector + its
            // one-line label above always visible; everything below folds away.
            ThemedButton {
                theme: root.uiTheme
                flat: true
                Layout.leftMargin: root.uiTheme.spacingSm
                text: root.routingDefaultRouteDetailsExpanded
                    ? root.tr("action.hide-details", "Hide details")
                    : root.tr("action.show-details", "Show details")
                onClicked: root.routingDefaultRouteDetailsExpanded = !root.routingDefaultRouteDetailsExpanded
            }

            // Explains the SELECTED default route inline; updates as the user
            // changes the dropdown.
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                visible: root.routingDefaultRouteDetailsExpanded && text !== ""
                text: {
                    if (root.uiRevision < 0 || !root.behaviorModeModel
                            || defaultRouteCombo.currentIndex < 0
                            || defaultRouteCombo.currentIndex >= root.behaviorModeModel.count)
                        return ""
                    var id = String(root.behaviorModeModel.get(
                        defaultRouteCombo.currentIndex).id || "")
                    return id === ""
                        ? ""
                        : root.tr("settings.routing-behavior.mode." + id + ".description", "")
                }
            }

            // Routing is by IP address, so a site that
            // reports your IP (2ip / whatismyip) can read the "wrong" address:
            // its measurement endpoint may live on a different IP than the page,
            // or several sites may share one CDN IP. Stated plainly so the user
            // does not read a shared-IP quirk as a routing failure.
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: root.routingDefaultRouteDetailsExpanded
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                // Render the 2ip / whatismyip references as full
                // clickable links that open in the external browser.
                textFormat: Text.StyledText
                linkColor: root.uiTheme.colorAccent
                onLinkActivated: function(link) { Pure.openExternalUrl(link) }
                text: root.tr("settings.routing-behavior.ip-routing-note",
                    "Routing works by IP address. An IP-check site (such as <a href=\"https://2ip.ru\">2ip.ru</a> or <a href=\"https://whatismyipaddress.com\">whatismyipaddress.com</a>) may show your provider's address. When sites share an IP, the selected shared-IP policy can leave it on the primary connection even for a site in your rules. The IP shown by a check does not by itself confirm another site's route.")
            }

            // Treat a bare domain rule as also covering its
            // subdomains. Partially mitigates the above for sites whose
            // measurement endpoint is a SUBDOMAIN of the same site. Writes the
            // per-SID `include-subdomains` flag; enforcement-only (the stored
            // rules and the drift hash stay on the bare rules). Default ON.
            Item {
                Layout.fillWidth: true
                Layout.preferredHeight: root.uiTheme.spacingSm
            }
            CheckBox {
                id: includeSubdomainsCheck
                property string searchTargetId: "setting.settings.routing-behavior.include-subdomains.label"
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                checked: panel.includeSubdomains
                text: root.tr("settings.routing-behavior.include-subdomains.label",
                    "Also cover subdomains for domain rules (treat “example.com” as “example.com” + “*.example.com”)")
                contentItem: Label {
                    text: includeSubdomainsCheck.text
                    leftPadding: includeSubdomainsCheck.indicator.width + includeSubdomainsCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: {
                    panel.includeSubdomains = checked
                    if (typeof root.routePolicyController.applyIncludeSubdomains === "function")
                        root.routePolicyController.applyIncludeSubdomains(checked)
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: root.routingDefaultRouteDetailsExpanded
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing-behavior.include-subdomains.note",
                    "On by default: a rule for a site also covers its subdomains, so “cdn.example.com” is included in the rule for “example.com”. Applies to all your domain rules at once. It only covers subdomains of the same site — an IP-check served from a different provider (a third-party domain) is not included by this rule — and may make more sites eligible for the additional connection. Turn it off to match the exact domain only.")
            }

            // Programs over sites: an application rule takes every address its
            // program uses. The price is always shown, never folded away.
            Item {
                Layout.fillWidth: true
                Layout.preferredHeight: root.uiTheme.spacingSm
            }
            CheckBox {
                id: appRulesTakeAllCheck
                property string searchTargetId: "setting.settings.routing-behavior.app-rules-take-all.label"
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                checked: panel.appRulesTakeAllAddresses
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing-behavior.app-rules-take-all.label",
                        "Programs in your rules take all their traffic")
                    : ""
                Accessible.description: appRulesTakeAllNote.text
                contentItem: Label {
                    text: appRulesTakeAllCheck.text
                    leftPadding: appRulesTakeAllCheck.indicator.width + appRulesTakeAllCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: {
                    var wanted = checked
                    panel.appRulesTakeAllAddresses = wanted
                    if (typeof root.routePolicyController.applyAppRulesTakeAllAddresses
                            === "function") {
                        // A refused write leaves the service as it was.
                        root.routePolicyController.applyAppRulesTakeAllAddresses(wanted,
                            function() {
                                panel.appRulesTakeAllAddresses = !wanted
                                appRulesTakeAllCheck.checked = !wanted
                            })
                    }
                }
            }
            Label {
                id: appRulesTakeAllNote
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing-behavior.app-rules-take-all.description",
                        "A program you named in a rule sends everything it connects to over that rule's connection, even to sites another rule sends over the other one. The connection is chosen per address, so those sites then go over it for every program on this computer.")
                    : ""
            }
        }
    }

    // Every confirmed VPN program, as the service holds them (the prefs copy
    // only until it has answered). Empty when none is set.
    function _vpnDisplayName() {
        var names = Pure.displayTextList(Pure.vpnProviderNames(
            typeof root.currentLinkProviders === "function" ? root.currentLinkProviders() : []))
        return names.length === 0 ? ""
            : Pure.listSummary(names, root.tr("status.app-unresolved-more", "+{n} more"))
    }

    // Dedicated "Your VPN client" group. Moved out of the leak-
    // protection group (per the placement decision) so it stays visible
    // regardless of leak protection. Captures WHICH program is the user's
    // VPN so its traffic keeps flowing over the primary link while leak
    // protection is on (an "Application -> primary route" rule is already a
    // leak-protection exemption; this only records the executable).
    GroupBox {
        id: vpnClientGroup
        title: root.tr("settings.routing.vpn-client.title", "Your VPN client")
        Layout.fillWidth: true

        // Follows the service set and the language. Empty: nothing confirmed.
        property string vpnName: root.uiRevision >= 0 ? panel._vpnDisplayName() : ""

        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.vpn-client.note",
                    "Point NetRuleRouter at the program you use as your VPN so its traffic keeps flowing over your main connection while leak protection is on.")
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: root.uiTheme.spacingSm
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    text: vpnClientGroup.vpnName !== ""
                        ? root.tr("settings.routing.vpn-client.current", "Current: {name}")
                            .replace("{name}", vpnClientGroup.vpnName)
                        : root.tr("settings.routing.vpn-client.none", "Not set")
                }
                ThemedButton {
                    property string searchTargetId: "action.vpn-setup"
                    theme: root.uiTheme
                    text: vpnClientGroup.vpnName !== ""
                        ? root.tr("settings.routing.vpn-client.change", "Change")
                        : root.tr("settings.routing.vpn-client.set-up", "Set up my VPN")
                    onClicked: if (typeof root.openVpnOnboarding === "function")
                        root.openVpnOnboarding()
                }
            }
            LinkProvidersPanel {
                root: panel.root
                Layout.fillWidth: true
            }
            // A VPN that has to connect through one channel: a rule on its
            // gateway, not an entry above (that one keeps its program on the
            // main link).
            VpnGatewayHelper {
                root: panel.root
                Layout.fillWidth: true
            }
            CheckBox {
                id: externalAddressAutoBox
                property string searchTargetId: "setting.settings.routing.vpn-client.external-address-auto"
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                checked: panel.externalAddressAutoCheck
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing.vpn-client.external-address-auto",
                        "Check the external address each time the additional connection comes up")
                    : ""
                Accessible.role: Accessible.CheckBox
                Accessible.name: text
                Accessible.description: externalAddressAutoNote.text
                contentItem: Label {
                    text: externalAddressAutoBox.text
                    leftPadding: externalAddressAutoBox.indicator.width
                        + externalAddressAutoBox.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: {
                    var wanted = checked
                    panel.externalAddressAutoCheck = wanted
                    if (typeof root.routePolicyController.applyExternalAddressAutoCheck
                            === "function") {
                        // A refused write leaves the service as it was.
                        root.routePolicyController.applyExternalAddressAutoCheck(wanted,
                            function() {
                                panel.externalAddressAutoCheck = !wanted
                                externalAddressAutoBox.checked = !wanted
                            })
                    }
                }
            }
            Label {
                id: externalAddressAutoNote
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingMd
                wrapMode: Text.WordWrap
                color: root.mutedTextColor
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing.vpn-client.external-address-auto-note",
                        "Once per connection, asks a public address server through the additional connection which address the internet sees, and shows it in a notice and under Connections. On by default: it costs a couple of tiny requests through your VPN. The “Check external address” button works either way.")
                    : ""
            }
        }
    }

    // A clicked radio no longer follows a `checked:` binding, so all three are
    // set from the panel's value whenever it changes.
    onLeakEffectiveChanged: _syncLeakRadios()
    function _syncLeakRadios() {
        leakOffRadio.checked = panel.leakEffective === "off"
        leakSitesRadio.checked = panel.leakEffective === "sites"
        leakEverythingRadio.checked = panel.leakEffective === "everything"
    }
    function _chooseLeakProtection(slug) {
        if (slug === panel.leakEffective) return
        // "Everything" while the additional connection is down stops the
        // internet at once, and protection over an adapter with no way out
        // blocks what the rules hand to it: confirm first, and keep the old
        // choice until the answer.
        var controller = root.interfacesRolesController
        var row = controller && typeof controller.boundSecondaryRow === "function"
            ? controller.boundSecondaryRow() : null
        var why = Pure.leakProtectionConfirmSlug(panel.leakEffective, slug, row)
        var proceed = function() { panel._commitLeakProtection(slug) }
        if (why === "holds-now" && typeof root.confirmLeakHoldsNow === "function") {
            panel._syncLeakRadios()
            root.confirmLeakHoldsNow(proceed)
            return
        }
        if (why === "unroutable" && typeof root.confirmUnroutableSecondary === "function") {
            panel._syncLeakRadios()
            root.confirmUnroutableSecondary(row, "leak-protection", proceed)
            return
        }
        panel._commitLeakProtection(slug)
    }
    // The write raises "Routed sites" to "Everything" under the additional
    // connection, which stops the internet while that connection is down:
    // the same yes as picking "Everything", the old route shown until then.
    function _chooseDefaultRoute(id) {
        var proceed = function() { panel._commitDefaultRoute(id) }
        if (typeof root.confirmDefaultRoute === "function") {
            defaultRouteCombo._syncFromState()
            root.confirmDefaultRoute(panel.leakEffective, id, proceed)
            return
        }
        proceed()
    }
    function _commitDefaultRoute(id) {
        panel.routeMode = id
        // The panel shows the raised level at once.
        panel.leakProtection = Pure.coerceLeakProtection(id, panel.leakProtection)
        if (typeof root.routePolicyController.applyRouteBehaviorMode === "function")
            root.routePolicyController.applyRouteBehaviorMode(id)
        defaultRouteCombo._syncFromState()
    }
    function _commitLeakProtection(slug) {
        panel.leakProtection = slug
        panel._syncLeakRadios()
        if (typeof root.routePolicyController.applyLeakProtection === "function")
            root.routePolicyController.applyLeakProtection(slug)
    }

    // Leak protection: one three-way choice. Every refinement below shows
    // only where it acts.
    GroupBox {
        id: leakProtectionGroup
        title: root.tr("settings.routing.kill-switch.title", "Leak protection")
        Layout.fillWidth: true
        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            SettingFocusBanner {
                id: leakFocusBanner
                root: panel.root
                visible: panel._focusId === "leak-protection" && !panel._focusFromSearch
                title: root.uiRevision >= 0 ? root.tr("tray.block-notice.title", "Connection blocked") : ""
                headline: root.uiRevision >= 0 && visible ? panel._focusHeadline() : ""
                details: root.uiRevision >= 0 && visible ? panel._focusDetails() : ""
                whatItDoes: root.uiRevision >= 0
                    ? root.tr("settings.routing.focus.leak-protection.what",
                        "With leak protection set to Everything, IPv6 goes out only through the additional connection: while that connection is down or carries no IPv6, IPv6 waits. With Routed sites, only the IPv6 addresses of your routed sites are held, and only while the additional connection carries no IPv6.")
                    : ""
                whenSafe: root.uiRevision >= 0
                    ? root.tr("settings.routing.focus.leak-protection.when-safe",
                        "Turning leak protection off opens IPv6 again, but it also stops blocking your routed traffic when the additional connection goes down. That is safe only if nothing you route needs to stay hidden, for example on a network you trust.")
                    : ""
                onDismissed: panel._focusId = ""
            }

            // The three levels share this parent, which makes them exclusive.
            ColumnLayout {
                id: leakProtectionChoice
                Layout.fillWidth: true
                spacing: root.uiTheme.spacingXs
                // The outline marks the chosen level; a layout child cannot
                // carry anchors of its own.
                Accessible.role: Accessible.Grouping
                Accessible.name: root.uiRevision >= 0
                    ? root.tr("settings.routing.kill-switch.title", "Leak protection") : ""

                ThemedRadioButton {
                    id: leakOffRadio
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    text: root.uiRevision >= 0
                        ? root.tr("settings.routing.leak-protection.option-off", "Off") : ""
                    Accessible.description: leakOffHelp.text
                    SettingFocusHighlight {
                        theme: root.uiTheme
                        shown: leakOffRadio.checked && panel._focusHighlightId === "leak-protection"
                    }
                    Component.onCompleted: checked = panel.leakEffective === "off"
                    onToggled: if (checked) panel._chooseLeakProtection("off")
                }
                Label {
                    id: leakOffHelp
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    Layout.leftMargin: root.uiTheme.spacingXl
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: root.uiRevision >= 0
                        ? root.tr("settings.routing.leak-protection.note-off",
                            "If the additional connection drops, traffic continues over your main connection.")
                        : ""
                }
                // Not offered while unmatched traffic already goes through the
                // additional connection: there it would mean "Everything".
                ThemedRadioButton {
                    id: leakSitesRadio
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    visible: root.uiRevision >= 0
                        && Pure.leakProtectionChoices(panel.routeMode).indexOf("sites") >= 0
                    text: root.uiRevision >= 0
                        ? root.tr("settings.routing.leak-protection.option-sites", "Routed sites") : ""
                    Accessible.description: leakSitesHelp.text
                    SettingFocusHighlight {
                        theme: root.uiTheme
                        shown: leakSitesRadio.checked && panel._focusHighlightId === "leak-protection"
                    }
                    Component.onCompleted: checked = panel.leakEffective === "sites"
                    onToggled: if (checked) panel._chooseLeakProtection("sites")
                }
                Label {
                    id: leakSitesHelp
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    Layout.leftMargin: root.uiTheme.spacingXl
                    visible: leakSitesRadio.visible
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: root.uiRevision >= 0
                        ? root.tr("settings.routing.leak-protection.note-sites",
                            "What your rules send through the additional connection never goes out the main one while strict protection is on, as it is by default. Everything else keeps working, though a few ordinary sites may not open until the additional connection is back.")
                        : ""
                }
                ThemedRadioButton {
                    id: leakEverythingRadio
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    text: root.uiRevision >= 0
                        ? root.tr("settings.routing.leak-protection.option-everything", "Everything") : ""
                    Accessible.description: leakEverythingHelp.text
                    SettingFocusHighlight {
                        theme: root.uiTheme
                        shown: leakEverythingRadio.checked && panel._focusHighlightId === "leak-protection"
                    }
                    Component.onCompleted: checked = panel.leakEffective === "everything"
                    onToggled: if (checked) panel._chooseLeakProtection("everything")
                }
                Label {
                    id: leakEverythingHelp
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    Layout.leftMargin: root.uiTheme.spacingXl
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: root.uiRevision >= 0
                        ? root.tr("settings.routing.leak-protection.note-everything",
                            "Nothing leaves except through the additional connection, your local network and what your rules send over the main connection. If the additional connection drops, the internet waits until it returns.")
                        : ""
                }
            }

            // "Show details" / "Hide details" disclosure for the full explainer.
            ThemedButton {
                theme: root.uiTheme
                flat: true
                visible: panel.leakOn
                Layout.leftMargin: root.uiTheme.spacingSm
                text: root.routingKsDetailsExpanded
                    ? root.tr("action.hide-details", "Hide details")
                    : root.tr("action.show-details", "Show details")
                onClicked: root.routingKsDetailsExpanded = !root.routingKsDetailsExpanded
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.leakOn && root.routingKsDetailsExpanded
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.kill-switch.description",
                    "Leak protection decides what happens to your traffic while the additional connection is unavailable: the VPN is disconnected, not started yet, or was reinstalled under a new name. \"Routed sites\" holds what your rules send through the additional connection — sites, IPs and applications; everything else keeps working as usual. \"Everything\" holds all traffic except your local network and what your rules send over the main connection.")
            }

            // Coverage caveat. Protection is IP-based
            // and learned from the system DNS observer, so freshly-rotated CDN
            // IPs have a brief gap and DoH-resolving apps bypass it entirely.
            // Stated plainly so users do not over-trust the guard.
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.leakOn && root.routingKsDetailsExpanded
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.kill-switch.coverage-note",
                    "How coverage works: protection tracks the IP addresses a routed site resolves to, learned by watching your system's DNS. It extends automatically as new addresses appear (e.g. when a site behind a CDN rotates IPs), but a brand-new address has a brief unprotected moment until it is seen. Apps that resolve names themselves over DNS-over-HTTPS (DoH) bypass this — turn off DoH in the browser/app for full protection. A diagnostic ping is the hardest case: it fires a single packet the instant a name resolves — before protection can catch up — and pinging a bare IP address skips name-based routing entirely; neither reflects how apps normally connect.")
            }

            // Acts only while everything is blocked: keeps name resolution
            // working over the main connection (port-scoped). Off cuts DNS too,
            // a total blackout.
            Item {
                visible: panel.offered.indexOf("allow-dns-over-primary") >= 0
                Layout.fillWidth: true
                Layout.preferredHeight: root.uiTheme.spacingSm
            }
            CheckBox {
                id: allowDnsOverPrimaryCheck
                property string searchTargetId: "setting.settings.routing.kill-switch.allow-dns-label"
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.offered.indexOf("allow-dns-over-primary") >= 0
                checked: panel.allowDnsOverPrimary
                text: root.tr("settings.routing.kill-switch.allow-dns-label",
                    "While everything is held, look up site names over the main connection")
                contentItem: Label {
                    text: allowDnsOverPrimaryCheck.text
                    leftPadding: allowDnsOverPrimaryCheck.indicator.width + allowDnsOverPrimaryCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: {
                    panel.allowDnsOverPrimary = checked
                    if (typeof root.routePolicyController.applyAllowDnsOverPrimary === "function")
                        root.routePolicyController.applyAllowDnsOverPrimary(checked)
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.offered.indexOf("allow-dns-over-primary") >= 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.kill-switch.allow-dns-note",
                    "On by default, so site names keep resolving while the additional connection is down — only through the DNS servers of your main connection and only on the DNS port. The cost: those servers, usually your provider's, see the names of the sites you open, including the ones your rules send through the additional connection; the traffic itself stays held. Turn it off for strict blocking: with name lookups cut too, nothing works until the additional connection returns.")
            }

            // What the user sees, not what is enforced: the banner Main.qml
            // shows while everything is blocked. Prefs-only, no service write.
            CheckBox {
                id: leakHoldWarnCheck
                property string searchTargetId: "setting.settings.routing.kill-switch.block-all-warn-label"
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.leakEffective === "everything"
                checked: root.uiRevision >= 0
                    ? root.prefs.warnKillSwitchBlockAll !== false : true
                text: root.tr("settings.routing.kill-switch.block-all-warn-label",
                    "Warn while leak protection is holding all traffic")
                contentItem: Label {
                    text: leakHoldWarnCheck.text
                    leftPadding: leakHoldWarnCheck.indicator.width + leakHoldWarnCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: { root.updatePrefs({ warnKillSwitchBlockAll: checked }); root.emitPrefs() }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.leakEffective === "everything"
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.kill-switch.block-all-warn-note",
                    "On by default: a banner appears while the additional connection is down and everything waits for it. Turn it off if you deliberately keep the service running with the VPN disconnected (e.g. from OS startup) and don't want the reminder.")
            }

            // Refinements of the levels that block.
            ColumnLayout {
                Layout.fillWidth: true
                Layout.leftMargin: root.uiTheme.spacingSm
                Layout.topMargin: root.uiTheme.spacingSm
                spacing: root.uiTheme.spacingSm
                visible: panel.offered.indexOf("kill-switch-protocols") >= 0
                // Which IP protocols leak protection cuts. ICMP (ping) is only
                // blockable at the packet layer. A tuning knob: Detailed mode.
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    Layout.topMargin: root.uiTheme.spacingSm
                    visible: panel.offered.indexOf("kill-switch-protocols") >= 0 && panel.detailedModeOn
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    text: root.tr("settings.routing.kill-switch.protocols.label",
                        "Protocols leak protection cuts")
                }
                Item {
                    Layout.fillWidth: true
                    visible: panel.offered.indexOf("kill-switch-protocols") >= 0 && panel.detailedModeOn
                    Layout.preferredHeight: ksProtocolsFlow.height
                    Flow {
                        id: ksProtocolsFlow
                        anchors.left: parent.left
                        anchors.right: parent.right
                        spacing: root.uiTheme.spacingMd
                        Repeater {
                            model: [
                                { slug: "tcp", bit: 1, tip: "Most web, email and app traffic (HTTP/HTTPS and similar)." },
                                { slug: "udp", bit: 2, tip: "DNS, video calls, games and other real-time traffic." },
                                { slug: "icmp", bit: 4, tip: "Ping and traceroute. These live only at the packet layer, so ICMP must be checked for the block to stop a ping." },
                                { slug: "igmp", bit: 8, tip: "Multicast group membership on the local network." },
                                { slug: "gre", bit: 16, tip: "A tunnelling protocol used by some VPNs (e.g. PPTP)." },
                                { slug: "esp", bit: 32, tip: "Encrypted IPsec VPN payloads." }
                            ]
                            delegate: CheckBox {
                                property string searchTargetId: "setting.settings.routing.kill-switch.protocols." + modelData.slug
                                // The last ticked box stays ticked: the service
                                // refuses a selection that blocks nothing. The
                                // stored "other" bit has no box and is kept as is.
                                readonly property bool lastOne:
                                    Pure.killSwitchProtocolLocked(panel.ksProtocols, modelData.bit)
                                text: root.tr("settings.routing.kill-switch.protocols." + modelData.slug,
                                    modelData.slug === "icmp"
                                        ? "ICMP (ping)"
                                        : modelData.slug.toUpperCase())
                                id: protocolBox
                                checked: (panel.ksProtocols & modelData.bit) !== 0
                                enabled: !lastOne
                                // A click drops the `checked:` binding; a refused
                                // write still has to show the mask the service kept.
                                Connections {
                                    target: panel
                                    function onKsProtocolsChanged() {
                                        protocolBox.checked = (panel.ksProtocols & modelData.bit) !== 0
                                    }
                                }
                                onToggled: {
                                    var m = checked
                                        ? (panel.ksProtocols | modelData.bit)
                                        : (panel.ksProtocols & ~modelData.bit)
                                    panel.ksProtocols = m & 0x7F
                                    if (typeof root.routePolicyController.applyKillSwitchProtocols === "function")
                                        root.routePolicyController.applyKillSwitchProtocols(panel.ksProtocols)
                                }
                                // Per-protocol hover tooltip + Accessible
                                // (a tooltip must never be the sole source of meaning,
                                // so the same text is also the accessible description).
                                ToolTip.visible: hovered
                                ToolTip.delay: 400
                                ToolTip.text: root.tr(
                                    "settings.routing.kill-switch.protocols." + modelData.slug + "-tooltip",
                                    modelData.tip)
                                Accessible.name: text
                                Accessible.description: lastOne
                                    ? ToolTip.text + " " + ksLastProtocolHint.text
                                    : ToolTip.text
                            }
                        }
                    }
                }
                Label {
                    id: ksLastProtocolHint
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    visible: panel.offered.indexOf("kill-switch-protocols") >= 0 && panel.detailedModeOn
                        && Pure.killSwitchProtocolsAtLastOne(panel.ksProtocols)
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: root.tr("settings.routing.kill-switch.protocols.last-one-hint",
                        "To turn leak protection off, choose Off above.")
                }
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    visible: panel.offered.indexOf("kill-switch-protocols") >= 0 && panel.detailedModeOn
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: root.tr("settings.routing.kill-switch.protocols.desc",
                        "Which IP protocols leak protection drops. ICMP covers ping/traceroute. TCP/UDP are enforced at the connection layer; ICMP/IGMP/GRE/ESP at the packet layer. All on by default — uncheck to let a protocol through even while the block is active. ICMP, IGMP, GRE and ESP are cut for the whole computer, not only for your account.")
                }
            }
        }
    }

    // Routing refinements, offered wherever the service acts on them whatever
    // the leak-protection level: `Pure.offeredRoutingSettings` decides, for
    // the terminal UI too.
    GroupBox {
        id: routingMethodGroup
        title: root.tr("settings.routing.routing-method.title", "Routing method")
        Layout.fillWidth: true
        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            // The cluster writes the shared service-stability config; where
            // that has no handler this note stands in for its controls.
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.offered.indexOf("service-stability-unavailable") >= 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.platformUnsupportedText
            }

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.offered.indexOf("service-stability-unavailable") < 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing.routing-method.scope-note",
                        "The settings in this group apply to every user of this computer and need administrator approval to change, except the shared-address ones, which are yours alone.")
                    : ""
            }

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.offered.indexOf("enforcement-mode") >= 0
                color: root.textColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.enforcement-mode.label",
                    "How routed traffic is enforced")
            }
            ThemedComboBox {
                id: enforcementModeCombo
                property string searchTargetId: "setting.settings.routing.enforcement-mode.label"
                accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.enforcement-mode.label", "How routed traffic is enforced") : ""
                theme: root.uiTheme
                visible: panel.offered.indexOf("enforcement-mode") >= 0
                Layout.fillWidth: true
                Layout.maximumWidth: 460
                // Mode A (reactive) is a non-maintained legacy fallback, offered
                // ONLY behind the Experimental opt-in. It used to also appear
                // whenever it happened to be the active mode — which sounds
                // harmless but wasn't: a service with a wiped state DB came up
                // in mode A, the selector then showed mode A as the current
                // choice, and the opt-in the user had deliberately left off
                // counted for nothing. Resolver (mode B) is always offered and
                // is the default, so nobody gets stranded by hiding mode A.
                // Mode A learns a rule host's addresses by watching system DNS, so
                // an OS without that observer cannot run it at all — offering the
                // choice there would be a mode that silently never enforces.
                readonly property bool showModeA:
                    root.uiRevision >= 0 && root.prefs.allowModeAKillswitch === true
                        && root.supports("dnsObserve")
                onShowModeAChanged: enforcementModeCombo._rebuildModel()
                model: ListModel {
                    ListElement { slug: "resolver"; label: "" }
                }
                textRole: "label"
                function _slugLabel(slug) {
                    return root.tr("settings.routing.enforcement-mode.option-" + slug,
                        slug === "resolver"
                            ? "Local DNS resolver (default)"
                            : "Watching system DNS (legacy)")
                }
                // Insert / remove the "reactive" (mode A) row at the head of the
                // model to match `showModeA`, keeping "resolver" always present.
                function _rebuildModel() {
                    var m = enforcementModeCombo.model
                    var hasA = m.count > 0 && String(m.get(0).slug) === "reactive"
                    if (enforcementModeCombo.showModeA && !hasA)
                        m.insert(0, { slug: "reactive", label: "" })
                    else if (!enforcementModeCombo.showModeA && hasA)
                        m.remove(0)
                    _refreshLabels()
                }
                function _indexOfSlug(slug) {
                    for (var i = 0; i < enforcementModeCombo.model.count; i += 1)
                        if (String(enforcementModeCombo.model.get(i).slug) === slug)
                            return i
                    return 0
                }
                function _refreshLabels() {
                    var m = enforcementModeCombo.model
                    for (var i = 0; i < m.count; i += 1)
                        m.setProperty(i, "label", _slugLabel(String(m.get(i).slug)))
                    _syncFromState()
                }
                function _syncFromState() {
                    currentIndex = _indexOfSlug(String(panel.enforcementMode))
                    displayText = _slugLabel(String(panel.enforcementMode))
                }
                Component.onCompleted: _rebuildModel()
                onActivated: {
                    var slug = String(model.get(currentIndex).slug)
                    displayText = _slugLabel(slug)
                    if (typeof panel._applyEnforcementMode === "function")
                        panel._applyEnforcementMode(slug)
                }
                Connections {
                    target: panel
                    function onEnforcementModeChanged() { enforcementModeCombo._syncFromState() }
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.offered.indexOf("enforcement-mode") >= 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.enforcement-mode.note",
                    "The resolver answers site-name lookups itself and sets up the route before the answer reaches the program, so even the first connection goes out the right way. It takes over system DNS while the service runs. Changes apply immediately — no service restart needed.")
            }

            Item {
                visible: panel.offered.indexOf("dns-via-secondary") >= 0
                Layout.fillWidth: true
                Layout.preferredHeight: root.uiTheme.spacingSm
            }
            // Where the service's own lookups leave from: either enforcement
            // mode, once an additional connection is bound.
            RowLayout {
                Layout.fillWidth: true
                visible: panel.offered.indexOf("dns-via-secondary") >= 0
                CheckBox {
                    id: dnsViaSecondaryCheck
                    property string searchTargetId: "setting.settings.routing.dns-via-secondary.label"
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    checked: panel.dnsViaSecondary
                    text: root.tr("settings.routing.dns-via-secondary.label",
                        "DNS through the tunnel")
                    contentItem: Label {
                        text: dnsViaSecondaryCheck.text
                        leftPadding: dnsViaSecondaryCheck.indicator.width + dnsViaSecondaryCheck.spacing
                        color: root.textColor
                        wrapMode: Text.WordWrap
                        verticalAlignment: Text.AlignVCenter
                    }
                    onToggled: panel._applyDnsViaSecondary(checked)
                    Connections {
                        target: panel
                        function onDnsViaSecondaryChanged() {
                            dnsViaSecondaryCheck.checked = panel.dnsViaSecondary
                        }
                    }
                }
                ThemedButton {
                    theme: root.uiTheme
                    flat: true
                    Layout.alignment: Qt.AlignRight | Qt.AlignVCenter
                    text: root.routingDnsViaSecondaryDetailsExpanded
                        ? root.tr("action.hide-details", "Hide details")
                        : root.tr("action.show-details", "Show details")
                    onClicked: root.routingDnsViaSecondaryDetailsExpanded = !root.routingDnsViaSecondaryDetailsExpanded
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.offered.indexOf("dns-via-secondary") >= 0
                    && root.routingDnsViaSecondaryDetailsExpanded
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.dns-via-secondary.note",
                    "The names in your rules for the additional connection are always looked up "
                    + "through it while it is up. With this on, the rest of NetRuleRouter's own "
                    + "lookups go through it too, to public DNS services (Cloudflare, Google, Quad9), "
                    + "so your provider neither sees nor alters those answers. Your programs' lookups "
                    + "of other sites still go to your provider's resolver. If the additional "
                    + "connection is not available, lookups go through the main one. Off by default.")
            }
            Item {
                visible: panel.offered.indexOf("dns-fast-answers") >= 0
                Layout.fillWidth: true
                Layout.preferredHeight: root.uiTheme.spacingSm
            }
            // Answer latency against route-install ordering: the local
            // resolver's own trade-off, so resolver mode only.
            CheckBox {
                id: dnsFastAnswersCheck
                property string searchTargetId: "setting.settings.routing.dns-fast-answers.label"
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.offered.indexOf("dns-fast-answers") >= 0
                checked: panel.dnsFastAnswers
                text: root.tr("settings.routing.dns-fast-answers.label",
                    "Fast DNS answers")
                contentItem: Label {
                    text: dnsFastAnswersCheck.text
                    leftPadding: dnsFastAnswersCheck.indicator.width + dnsFastAnswersCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: panel._applyDnsFastAnswers(checked)
                Connections {
                    target: panel
                    function onDnsFastAnswersChanged() {
                        dnsFastAnswersCheck.checked = panel.dnsFastAnswers
                    }
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.offered.indexOf("dns-fast-answers") >= 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.dns-fast-answers.note",
                    "Answer apps immediately; route protection finishes in the background. "
                    + "Turning this off can slow down page loads.")
            }
            Item {
                Layout.fillWidth: true
                Layout.preferredHeight: root.uiTheme.spacingSm
            }
            // Virtual addresses come from the local resolver. Where no TUN
            // adapter opens, the setting is named and explained instead.
            ColumnLayout {
                Layout.fillWidth: true
                visible: panel.offered.indexOf("fake-ip-unavailable") >= 0
                spacing: root.uiTheme.spacingXs
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    text: root.tr("settings.routing.fake-ip.label",
                        "Route sites over virtual addresses (fake-IP)")
                }
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: root.platformUnsupportedText
                }
            }
            RowLayout {
                Layout.fillWidth: true
                visible: panel.offered.indexOf("fake-ip-enabled") >= 0
                CheckBox {
                    id: fakeIpCheck
                    property string searchTargetId: "setting.settings.routing.fake-ip.label"
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    checked: panel.fakeIpEnabled
                    text: root.tr("settings.routing.fake-ip.label",
                        "Route sites over virtual addresses (fake-IP)")
                    contentItem: Label {
                        text: fakeIpCheck.text
                        leftPadding: fakeIpCheck.indicator.width + fakeIpCheck.spacing
                        color: root.textColor
                        wrapMode: Text.WordWrap
                        verticalAlignment: Text.AlignVCenter
                    }
                    onToggled: panel._applyFakeIpEnabled(checked)
                    Connections {
                        target: panel
                        function onFakeIpEnabledChanged() { fakeIpCheck.checked = panel.fakeIpEnabled }
                    }
                }
                ThemedButton {
                    theme: root.uiTheme
                    flat: true
                    Layout.alignment: Qt.AlignRight | Qt.AlignVCenter
                    text: root.routingFakeIpDetailsExpanded
                        ? root.tr("action.hide-details", "Hide details")
                        : root.tr("action.show-details", "Show details")
                    onClicked: root.routingFakeIpDetailsExpanded = !root.routingFakeIpDetailsExpanded
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.offered.indexOf("fake-ip-enabled") >= 0
                    && root.routingFakeIpDetailsExpanded
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.fake-ip.note",
                    "Virtual addresses can help apply site rules when several sites share a real IP, including on a first connection. This requires the local DNS resolver. Apps using their own DNS or direct IP addresses may bypass this mechanism, and failures can prevent it from working. On Windows, turning this on loads the bundled Wintun virtual-adapter driver (signed by WireGuard LLC). On by default on a new install.")
            }
            // Driver status line — hidden on builds that ship no driver binary
            // (Linux/macOS: kernel TUN is native) and until the probe answers.
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.offered.indexOf("fake-ip-enabled") >= 0
                    && panel.fakeIpDriverVerdict !== ""
                    && panel.fakeIpDriverVerdict !== "none"
                color: panel.fakeIpDriverVerdict === "genuine"
                    ? root.mutedTextColor : root.uiTheme.colorWarning
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.fake-ip.driver-status",
                        "Virtual-adapter driver (Wintun): ")
                    + panel._fakeIpDriverVerdictLabel()
            }
            // The two fake-IP refinements act only while fake-IP is on; as
            // tuning knobs they also wait for Detailed mode.
            CheckBox {
                id: fakeIpUdpRelayCheck
                property string searchTargetId: "setting.settings.routing.fake-ip-udp-relay.label"
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.offered.indexOf("fake-ip-udp-relay") >= 0
                    && panel.detailedModeOn
                checked: panel.fakeIpUdpRelay
                text: root.tr("settings.routing.fake-ip-udp-relay.label",
                    "Fake-IP UDP relay (experimental)")
                contentItem: Label {
                    text: fakeIpUdpRelayCheck.text
                    leftPadding: fakeIpUdpRelayCheck.indicator.width + fakeIpUdpRelayCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: panel._applyFakeIpUdpRelay(checked)
                Connections {
                    target: panel
                    function onFakeIpUdpRelayChanged() {
                        fakeIpUdpRelayCheck.checked = panel.fakeIpUdpRelay
                    }
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.offered.indexOf("fake-ip-udp-relay") >= 0
                    && panel.detailedModeOn
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.fake-ip-udp-relay.note",
                    "Carry QUIC/HTTP-3 through the relay instead of forcing browsers to fall back to TCP.")
            }
            CheckBox {
                id: fakeIpInstantRstCheck
                property string searchTargetId: "setting.settings.routing.fake-ip-instant-rst.label"
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.offered.indexOf("fake-ip-instant-rst") >= 0
                    && panel.detailedModeOn
                checked: panel.fakeIpInstantRst
                text: root.tr("settings.routing.fake-ip-instant-rst.label",
                    "Instant reset when the additional connection is unavailable")
                contentItem: Label {
                    text: fakeIpInstantRstCheck.text
                    leftPadding: fakeIpInstantRstCheck.indicator.width + fakeIpInstantRstCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: panel._applyFakeIpInstantRst(checked)
                Connections {
                    target: panel
                    function onFakeIpInstantRstChanged() {
                        fakeIpInstantRstCheck.checked = panel.fakeIpInstantRst
                    }
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.offered.indexOf("fake-ip-instant-rst") >= 0
                    && panel.detailedModeOn
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.fake-ip-instant-rst.note",
                    "On (default): when the additional connection is unavailable, apps are refused right away and can retry. Off: connections wait up to 10 seconds for the connection to come back.")
            }

            // Shared addresses — one frame for the two settings that answer "a
            // single IP serves several sites", on two axes: the combo box
            // decides ROUTING while the additional adapter is up (any level),
            // the check box BLOCKING while it is down (leak protection on).
            Item {
                visible: panel.offered.indexOf("shared-ip-policy") >= 0
                Layout.fillWidth: true
                Layout.preferredHeight: root.uiTheme.spacingSm
            }
            GroupBox {
                id: sharedAddressesGroup
                visible: panel.offered.indexOf("shared-ip-policy") >= 0
                Layout.fillWidth: true
                title: root.tr("settings.routing.shared-addresses.title",
                    "Shared addresses (one IP serving several sites)")

                ColumnLayout {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    spacing: root.uiTheme.spacingSm

                    // Routing axis. When a routed domain shares its IP with
                    // unrelated sites (shared CDN, e.g. Cloudflare), IP-level
                    // routing can't separate them — this picks the trade-off.
                    // Writes the per-SID `shared-ip-policy`; enforcement-only.
                    // Default balanced.
                    Label {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 0
                        visible: panel.offered.indexOf("shared-ip-policy") >= 0
                        color: root.mutedTextColor
                        wrapMode: Text.WordWrap
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        text: root.tr("settings.routing.shared-addresses.routing-axis",
                            "While the additional adapter is up: whether a shared IP is routed through it.")
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 0
                        visible: panel.offered.indexOf("shared-ip-policy") >= 0
                        color: root.textColor
                        wrapMode: Text.WordWrap
                        text: root.tr("settings.routing-behavior.shared-ip.label",
                            "When a routed domain shares an IP address with other sites")
                    }
                    ThemedComboBox {
                        id: sharedIpCombo
                        property string searchTargetId: "setting.settings.routing-behavior.shared-ip.label"
                        accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing-behavior.shared-ip.label", "When a routed domain shares an IP address with other sites") : ""
                        theme: root.uiTheme
                        visible: panel.offered.indexOf("shared-ip-policy") >= 0
                        Layout.fillWidth: true
                        Layout.maximumWidth: 460
                        model: ListModel {
                            ListElement { slug: "majority-of-ip"; label: "" }
                            ListElement { slug: "majority-of-rules"; label: "" }
                            ListElement { slug: "any-rule-domain"; label: "" }
                        }
                        textRole: "label"
                        function _slugLabel(slug) {
                            return root.tr("settings.routing-behavior.shared-ip.option-" + slug,
                                slug === "majority-of-ip"
                                    ? "Route the shared IP only if most sites on it are yours (balanced)"
                                    : slug === "majority-of-rules"
                                        ? "Route the shared IP only if it holds most of your rules (cautious)"
                                        : "Always route the whole shared IP (aggressive)")
                        }
                        function _indexOfSlug(slug) {
                            for (var i = 0; i < sharedIpCombo.model.count; i += 1)
                                if (String(sharedIpCombo.model.get(i).slug) === slug)
                                    return i
                            return 0
                        }
                        function _refreshLabels() {
                            var m = sharedIpCombo.model
                            for (var i = 0; i < m.count; i += 1)
                                m.setProperty(i, "label", _slugLabel(String(m.get(i).slug)))
                            _syncFromState()
                        }
                        function _syncFromState() {
                            currentIndex = _indexOfSlug(String(panel.sharedIpPolicy))
                            displayText = _slugLabel(String(panel.sharedIpPolicy))
                        }
                        Component.onCompleted: _refreshLabels()
                        onActivated: {
                            var slug = String(model.get(currentIndex).slug)
                            panel.sharedIpPolicy = slug
                            displayText = _slugLabel(slug)
                            if (typeof root.routePolicyController.applySharedIpPolicy === "function")
                                root.routePolicyController.applySharedIpPolicy(slug)
                        }
                        Connections {
                            target: panel
                            function onSharedIpPolicyChanged() { sharedIpCombo._syncFromState() }
                        }
                        Connections {
                            target: root
                            function onUiRevisionChanged() { sharedIpCombo._refreshLabels() }
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 0
                        Layout.leftMargin: root.uiTheme.spacingSm
                        visible: panel.offered.indexOf("shared-ip-policy") >= 0
                        color: root.mutedTextColor
                        wrapMode: Text.WordWrap
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        text: root.tr("settings.routing-behavior.shared-ip.note",
                            "Some sites (e.g. behind Cloudflare) share one IP with unrelated sites, and IP routing can't tell them apart. “Balanced” routes such an IP through the additional adapter only when your sites are the majority on it; “Cautious” only when that IP carries most of your rules; “Aggressive” always routes it (the others on it come along too). Truly separating two sites on one IP by name is not implemented in the current version.")
                    }

                    // Blocking axis. Big sites serve many hostnames from one
                    // front-end address (gemini.search.example and www.search.example
                    // share IPs), so pinning every routed address can cut
                    // ordinary sites. Default OFF = "smart" (shared addresses
                    // are not pinned); ON = strict historic behaviour. Snapshot
                    // is the SSOT (no prefs mirror), mirroring the DoH-lockdown
                    // toggle.
                    Item {
                        visible: panel.offered.indexOf("kill-switch-strict-shared-ips") >= 0
                        Layout.fillWidth: true
                        Layout.preferredHeight: root.uiTheme.spacingSm
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 0
                        visible: panel.offered.indexOf("kill-switch-strict-shared-ips") >= 0
                        color: root.mutedTextColor
                        wrapMode: Text.WordWrap
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        text: root.tr("settings.routing.shared-addresses.blocking-axis",
                            "While the additional adapter is down: whether shared addresses are blocked.")
                    }
                    CheckBox {
                        id: ksStrictSharedCheck
                        property string searchTargetId: "setting.settings.routing.kill-switch.shared-strict-label"
                        Layout.fillWidth: true
                        Layout.preferredWidth: 0
                        visible: panel.offered.indexOf("kill-switch-strict-shared-ips") >= 0
                        checked: panel.ksStrictSharedIps
                        text: root.tr("settings.routing.kill-switch.shared-strict-label",
                            "Strict: no exceptions while the additional connection is down (some ordinary sites may stop opening)")
                        contentItem: Label {
                            text: ksStrictSharedCheck.text
                            leftPadding: ksStrictSharedCheck.indicator.width + ksStrictSharedCheck.spacing
                            color: root.textColor
                            wrapMode: Text.WordWrap
                            verticalAlignment: Text.AlignVCenter
                        }
                        onToggled: {
                            panel.ksStrictSharedIps = checked
                            if (typeof root.routePolicyController.applyKillSwitchStrictSharedIps === "function")
                                root.routePolicyController.applyKillSwitchStrictSharedIps(checked)
                        }
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        flat: true
                        Layout.leftMargin: root.uiTheme.spacingSm
                        visible: panel.offered.indexOf("kill-switch-strict-shared-ips") >= 0
                        text: root.routingSharedStrictDetailsExpanded
                            ? root.tr("action.hide-details", "Hide details")
                            : root.tr("action.show-details", "Show details")
                        onClicked: root.routingSharedStrictDetailsExpanded = !root.routingSharedStrictDetailsExpanded
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 0
                        Layout.leftMargin: root.uiTheme.spacingSm
                        visible: panel.offered.indexOf("kill-switch-strict-shared-ips") >= 0
                            && root.routingSharedStrictDetailsExpanded
                        color: root.mutedTextColor
                        wrapMode: Text.WordWrap
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        text: root.tr("settings.routing.kill-switch.shared-strict-note",
                            "On (the default): safer. No traffic of routed sites goes out through the main connection, but some ordinary sites may stop opening until the additional connection is back. Off: more convenient. Ordinary sites keep opening while the additional connection is down, but some traffic of routed sites may go out through the main connection.")
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 0
                        Layout.leftMargin: root.uiTheme.spacingSm
                        visible: panel.offered.indexOf("kill-switch-strict-shared-ips") >= 0
                            && !panel.ksStrictSharedIps
                            && (root.uiRevision >= 0
                                ? Number(root.routingState.killSwitchSharedIpExemptions || 0) > 0
                                : false)
                        color: root.uiTheme.colorWarning
                        wrapMode: Text.WordWrap
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        text: root.tr("settings.routing.kill-switch.shared-smart-warning",
                            "Leak protection is less strict, addresses left unblocked: ")
                            + (root.uiRevision >= 0
                                ? Number(root.routingState.killSwitchSharedIpExemptions || 0) : 0)
                    }
                    // The count alone says something is excluded but not what,
                    // so the same "Show details" affordance used above opens
                    // the addresses themselves. The list arrives with the
                    // connect snapshot only when the running service reports
                    // it; when it does not, the expander says so instead of
                    // showing an empty box.
                    ThemedButton {
                        theme: root.uiTheme
                        flat: true
                        Layout.leftMargin: root.uiTheme.spacingSm
                        visible: panel.offered.indexOf("kill-switch-strict-shared-ips") >= 0
                            && !panel.ksStrictSharedIps
                            && (root.uiRevision >= 0
                                ? Number(root.routingState.killSwitchSharedIpExemptions || 0) > 0
                                : false)
                        text: root.routingSharedExemptAddressesExpanded
                            ? root.tr("action.hide-details", "Hide details")
                            : root.tr("action.show-details", "Show details")
                        onClicked: root.routingSharedExemptAddressesExpanded =
                            !root.routingSharedExemptAddressesExpanded
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 0
                        Layout.leftMargin: root.uiTheme.spacingSm
                        visible: root.routingSharedExemptAddressesExpanded
                            && panel.offered.indexOf("kill-switch-strict-shared-ips") >= 0
                            && !panel.ksStrictSharedIps
                            && panel.sharedExemptAddresses.length === 0
                        color: root.mutedTextColor
                        wrapMode: Text.WordWrap
                        font.pixelSize: root.uiTheme.baseFontSizePx - 1
                        text: root.tr("settings.routing.kill-switch.shared-smart-list-unavailable",
                            "The running service reports how many addresses are left unblocked, but not which ones.")
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: root.uiTheme.spacingSm
                        spacing: root.uiTheme.spacingSm
                        visible: root.routingSharedExemptAddressesExpanded
                            && panel.offered.indexOf("kill-switch-strict-shared-ips") >= 0
                            && !panel.ksStrictSharedIps
                            && panel.sharedExemptAddresses.length > 0
                        Label {
                            Layout.fillWidth: true
                            Layout.preferredWidth: 0
                            color: root.mutedTextColor
                            wrapMode: Text.WordWrap
                            font.pixelSize: root.uiTheme.baseFontSizePx - 1
                            text: root.tr("settings.routing.kill-switch.shared-smart-list-title",
                                "Unblocked addresses")
                        }
                        ThemedButton {
                            property string searchTargetId: "action.copy-protected-addresses"
                            theme: root.uiTheme
                            flat: true
                            text: root.tr("settings.routing.kill-switch.copy-addresses",
                                "Copy addresses")
                            onClicked: {
                                var bridge = (typeof nrrNativeBridge !== "undefined")
                                    ? nrrNativeBridge : null
                                if (bridge && typeof bridge.copyToClipboard === "function") {
                                    bridge.copyToClipboard(panel._exemptAddressLines().join("\n"))
                                    root.statusLine = root.tr("status.copied-to-clipboard",
                                        "Copied to clipboard.")
                                }
                            }
                        }
                    }
                    ScrollView {
                        Layout.fillWidth: true
                        Layout.leftMargin: root.uiTheme.spacingSm
                        Layout.preferredHeight: Math.min(160,
                            Math.max(48, panel.sharedExemptAddresses.length
                                * (root.uiTheme.baseFontSizePx + 6) + 12))
                        clip: true
                        visible: root.routingSharedExemptAddressesExpanded
                            && panel.offered.indexOf("kill-switch-strict-shared-ips") >= 0
                            && !panel.ksStrictSharedIps
                            && panel.sharedExemptAddresses.length > 0
                        // Read-only but selectable so a support hand-off can
                        // copy the whole set with Ctrl+A / Ctrl+C.
                        TextEdit {
                            readOnly: true
                            selectByMouse: true
                            wrapMode: TextEdit.NoWrap
                            color: root.textColor
                            selectionColor: root.uiTheme.colorSelection
                            font.family: "Consolas, monospace"
                            font.pixelSize: root.uiTheme.baseFontSizePx - 1
                            text: panel._exemptAddressLines().join("\n")
                        }
                    }
                }
            }

            // Secondary tunnel liveness window: an ICMP probe that treats
            // the tunnel as down when its next hop stays unreachable for N
            // seconds, at any leak-protection level. Opt-in.
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.topMargin: root.uiTheme.spacingSm
                visible: panel.offered.indexOf("secondary-liveness-window-secs") >= 0
                color: root.textColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.liveness-window.label",
                    "Additional tunnel liveness window")
            }
            ThemedComboBox {
                id: livenessWindowCombo
                property string searchTargetId: "setting.settings.routing.liveness-window.label"
                accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.liveness-window.label", "Additional tunnel liveness window") : ""
                theme: root.uiTheme
                visible: panel.offered.indexOf("secondary-liveness-window-secs") >= 0
                Layout.fillWidth: true
                Layout.maximumWidth: 460
                model: ListModel {
                    ListElement { secs: 0; kind: "disabled" }
                    ListElement { secs: 10; kind: "preset" }
                    ListElement { secs: 30; kind: "preset" }
                    ListElement { secs: 60; kind: "preset" }
                    ListElement { secs: 90; kind: "preset" }
                    ListElement { secs: 120; kind: "preset" }
                    ListElement { secs: 240; kind: "preset" }
                    ListElement { secs: -1; kind: "custom" }
                }
                textRole: "label"
                // The dropdown delegate reads its text via
                // labelResolver FIRST (ThemedComboBox._labelFor); the `label`
                // role is bolted on at runtime via setProperty and is invisible
                // to the delegate's bound context, so without this resolver the
                // popup rendered raw "QQmlDMAbstractItemModelData" objects.
                // secs/kind are statically declared in every ListElement, so
                // they are always readable in the delegate.
                labelResolver: function(item) {
                    return item
                        ? livenessWindowCombo._optLabel(item.secs | 0, String(item.kind))
                        : ""
                }
                function _optLabel(secs, kind) {
                    // Mark the default choice in the list itself
                    // (the user asked "which one is the default?").
                    if (kind === "disabled")
                        return root.tr("settings.routing.liveness-window.option-disabled",
                            "Disabled (default)")
                    if (kind === "custom")
                        return root.tr("settings.routing.liveness-window.option-custom",
                            "Custom…")
                    return secs + " " + root.tr("settings.routing.liveness-window.seconds-unit",
                        "seconds")
                }
                function _indexOfSecs(secs) {
                    if (secs === 0) return 0
                    for (var i = 1; i < livenessWindowCombo.model.count - 1; i += 1)
                        if ((livenessWindowCombo.model.get(i).secs | 0) === secs)
                            return i
                    // Non-preset, non-zero → the "Custom…" entry (last row).
                    return livenessWindowCombo.model.count - 1
                }
                function _refreshLabels() {
                    var m = livenessWindowCombo.model
                    for (var i = 0; i < m.count; i += 1)
                        m.setProperty(i, "label",
                            _optLabel(m.get(i).secs | 0, String(m.get(i).kind)))
                    _syncFromState()
                }
                function _syncFromState() {
                    var idx = _indexOfSecs(panel.livenessWindowSecs | 0)
                    currentIndex = idx
                    var it = livenessWindowCombo.model.get(idx)
                    displayText = _optLabel(it.secs | 0, String(it.kind))
                }
                Component.onCompleted: _refreshLabels()
                onActivated: {
                    var it = model.get(currentIndex)
                    var kind = String(it.kind)
                    displayText = _optLabel(it.secs | 0, kind)
                    if (kind === "custom") {
                        // Reveal the spin box; apply its current value so the
                        // choice takes effect immediately (clamped to >= 5).
                        panel.livenessCustomSelected = true
                        panel._applyLivenessWindow(livenessCustomSpin.value)
                    } else {
                        panel.livenessCustomSelected = false
                        panel._applyLivenessWindow(it.secs | 0)
                    }
                }
                Connections {
                    target: panel
                    function onLivenessWindowSecsChanged() { livenessWindowCombo._syncFromState() }
                }
                Connections {
                    target: root
                    function onUiRevisionChanged() { livenessWindowCombo._refreshLabels() }
                }
            }
            ThemedSpinBox {
                id: livenessCustomSpin
                accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.liveness-window.label", "Additional tunnel liveness window") : ""
                theme: root.uiTheme
                Layout.leftMargin: root.uiTheme.spacingSm
                from: 5
                to: 3600
                stepSize: 5
                // Shown only while the "Custom…" option is active (explicit
                // selection, or a persisted non-preset non-zero value).
                visible: panel.offered.indexOf("secondary-liveness-window-secs") >= 0
                    && (panel.livenessCustomSelected
                        || (panel.livenessWindowSecs !== 0
                            && !panel._isLivenessPreset(panel.livenessWindowSecs)))
                value: (panel.livenessWindowSecs !== 0)
                    ? Math.max(5, Math.min(3600, panel.livenessWindowSecs))
                    : 5
                onValueModified: panel._applyLivenessWindow(value)
            }
            // The bare spin box gave no clue what it counts or its
            // limits (user report). State the unit + range explicitly.
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: livenessCustomSpin.visible
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.liveness-window.custom-range",
                    "Seconds — from 5 to 3600.")
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.offered.indexOf("secondary-liveness-window-secs") >= 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.liveness-window.note",
                    "Optional. When set, NetRuleRouter actively pings the additional adapter's next hop; if it stays unreachable for this many seconds, the additional connection counts as down even though the adapter is still up and no traffic has failed yet: with leak protection on, what it carries is blocked; with it off, that traffic goes over the main connection. Off by default. It may false-positive if the tunnel peer silently drops ICMP (many VPNs do), so leave it off unless you know the peer answers pings.")
            }
        }
    }

    // WSL, containers and VMs reach the internet as traffic this computer
    // forwards, which the user's own guard does not see; the answer says whether
    // it gets that guard's blocks. Shown wherever the platform guards it: a
    // guest on a bridge is forwarded too, whatever its adapter is called.
    GroupBox {
        id: forwardedGroup
        property string searchTargetId: "setting.settings.routing.forwarded-traffic.choice"
        function focusSearchTarget() {
            if (panel.forwardedOutage === "unprotected") forwardedUnprotectedRadio.forceActiveFocus()
            else forwardedAsComputerRadio.forceActiveFocus()
        }
        title: root.uiRevision >= 0
            ? root.tr("settings.routing.forwarded-traffic.title", "WSL, containers and virtual machines") : ""
        Layout.fillWidth: true
        visible: root.supports("forwardedTrafficGuard")

        function _answer(slug) {
            var previous = panel.forwardedOutage
            if (previous === slug) return
            panel.forwardedOutage = slug
            root.routePolicyController.applyForwardedOutage(slug, function() {
                panel.forwardedOutage = previous
            })
        }

        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing.forwarded-traffic.description",
                        "Programs in WSL, containers and virtual machines reach the internet through this computer, yet leak protection does not see them on its own. Choose what they get while the additional connection is down.")
                    : ""
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.forwardedOutage === ""
                color: root.textColor
                wrapMode: Text.WordWrap
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing.forwarded-traffic.unanswered",
                        "Not chosen yet: they are protected like this computer.")
                    : ""
            }
            ThemedRadioButton {
                id: forwardedAsComputerRadio
                SettingFocusHighlight {
                    theme: root.uiTheme
                    shown: panel._focusHighlightId === "forwarded-traffic"
                }
                theme: root.uiTheme
                Layout.fillWidth: true
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing.forwarded-traffic.as-computer.label",
                        "Same as this computer (recommended)")
                    : ""
                Accessible.description: forwardedAsComputerNote.text
                checked: panel.forwardedOutage === "as-computer"
                onToggled: if (checked) forwardedGroup._answer("as-computer")
            }
            Label {
                id: forwardedAsComputerNote
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingLg
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing.forwarded-traffic.as-computer.note",
                        "Addresses your rules send through the additional connection reach them only through it, as they do your programs; while it is down those stay closed, and when this computer blocks everything, so is their traffic. Works while leak protection is on.")
                    : ""
            }
            ThemedRadioButton {
                id: forwardedUnprotectedRadio
                theme: root.uiTheme
                Layout.fillWidth: true
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing.forwarded-traffic.unprotected.label", "Do not protect")
                    : ""
                Accessible.description: forwardedUnprotectedNote.text
                checked: panel.forwardedOutage === "unprotected"
                onToggled: if (checked) forwardedGroup._answer("unprotected")
            }
            Label {
                id: forwardedUnprotectedNote
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingLg
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing.forwarded-traffic.unprotected.note",
                        "While the additional connection is down, they reach everything over the main connection, including addresses your rules send through the additional one.")
                    : ""
            }
        }
    }

    // Local networks, at any leak-protection level: rules never route them and
    // leak protection leaves them open. The service lists what it recognises;
    // here the user refuses a discovered segment or names one nothing on the
    // machine reveals (a hypervisor in NAT mode creates no host interface).
    // Per-SID, no elevation.
    GroupBox {
        id: localNetworksGroup
        title: root.tr("settings.routing.local-networks.title", "Local networks")
        Layout.fillWidth: true
        visible: panel.offered.indexOf("local-networks") >= 0

        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.local-networks.description",
                    "These networks stay reachable whatever your rules and leak protection do: a router, a printer or a virtual machine on them keeps working, and traffic to them goes straight there, never through the additional connection.")
            }

            // The banner's "Stop asking" lives here too, so it can be undone
            // from the same place the networks are listed.
            CheckBox {
                id: localNetworksAutoAcceptCheck
                property string searchTargetId: "setting.settings.routing.local-networks.auto-accept"
                Layout.fillWidth: true
                visible: panel.localNetworksSupported
                checked: panel.localNetworksAutoAccept
                text: root.tr("settings.routing.local-networks.auto-accept",
                    "Keep newly found local networks reachable without asking")
                Accessible.name: text
                onToggled: root.routePolicyController.applyLocalNetworksAutoAccept(checked)
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                visible: panel.localNetworksSupported
                text: root.tr("settings.routing.local-networks.auto-accept-hint",
                    "A hypervisor, WSL or a second VPN adds a network of its own over time. With this on they stay reachable and no question is shown; every network is still listed below and any of them can be refused.")
            }

            Repeater {
                model: panel.localNetworks
                delegate: RowLayout {
                    required property var modelData
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm

                    readonly property string reasonText: panel.localNetworkReasonText(modelData)

                    CheckBox {
                        checked: modelData.allowed === true
                        enabled: parent.reasonText === ""
                        onToggled: panel.setLocalNetworkAllowed(
                            String(modelData.cidr), checked)
                        Accessible.name: String(modelData.cidr)
                        Accessible.description: parent.reasonText
                    }
                    Label {
                        text: String(modelData.cidr)
                        color: parent.reasonText === "" ? root.textColor : root.mutedTextColor
                    }
                    Label {
                        Layout.fillWidth: true
                        elide: Text.ElideRight
                        textFormat: Text.PlainText
                        color: root.mutedTextColor
                        text: parent.reasonText === ""
                            ? panel.localNetworkSubtitle(modelData)
                            : panel.localNetworkSubtitle(modelData) + " — " + parent.reasonText
                    }
                    Label {
                        visible: modelData["decided-by-user"] !== true
                        color: root.uiTheme.colorWarning
                        text: root.tr("settings.routing.local-networks.undecided",
                            "no answer yet")
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        visible: String(modelData.kind) === "manual"
                        text: root.tr("action.delete", "Delete")
                        onClicked: panel.forgetLocalNetwork(String(modelData.cidr))
                    }
                }
            }

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.localNetworksSupported && panel.localNetworks.length === 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.local-networks.empty",
                    "No local networks found yet. Add one below if you reach a virtual machine at an address this list does not show.")
            }

            // A discovered network is exempt by default, so its tick says
            // nothing about whether the user agreed. Until it does, the offer
            // banner keeps asking — one confirm here answers for all of them.
            ColumnLayout {
                Layout.fillWidth: true
                visible: panel.undecidedLocalNetworks.length > 0
                spacing: root.uiTheme.spacingSm

                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    text: root.tr("settings.routing.local-networks.undecided-hint",
                        "A tick alone is what this computer does by default, not your answer. Confirm and the offer stops coming back.")
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("status.local-network-offer-keep", "Keep them reachable")
                    onClicked: panel.confirmUndecidedLocalNetworks()
                    Accessible.name: text
                }
            }

            RowLayout {
                Layout.fillWidth: true
                visible: panel.localNetworksSupported
                spacing: root.uiTheme.spacingSm
                ThemedTextField {
                    id: localNetworkInput
                    property string searchTargetId: "action.local-network-add"
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    placeholderText: root.tr("settings.routing.local-networks.add-placeholder",
                        "For example 10.0.2.0/24")
                    Accessible.name: root.tr("settings.routing.local-networks.add",
                        "Add a network")
                }
                ThemedButton {
                    theme: root.uiTheme
                    text: root.tr("settings.routing.local-networks.add", "Add a network")
                    enabled: localNetworkInput.text.trim() !== ""
                    onClicked: {
                        panel.setLocalNetworkAllowed(localNetworkInput.text.trim(), true)
                        localNetworkInput.text = ""
                    }
                }
            }

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.localNetworkError !== ""
                color: root.uiTheme.colorWarning
                wrapMode: Text.WordWrap
                text: panel.localNetworkError
            }
        }
    }

    // Home and local network names. One list for the machine, pre-filled;
    // names under a listed suffix are left to the network's own resolver. A
    // change is an administrator's (dns.local-suffixes.set; the launcher
    // relays the refusal through the broker); the main link's own suffix is
    // offered here, never applied by itself.
    GroupBox {
        id: localSuffixesGroup
        title: root.tr("settings.routing.local-suffixes.title", "Home and local network names")
        Layout.fillWidth: true

        property var _suffixes: []
        property var _offered: []
        property bool _loading: false
        property bool _loaded: false
        property bool _loadFailed: false
        property bool _saving: false

        function _load() {
            if (localSuffixesGroup._loading) return
            if (typeof root.rpc.rpcLocalDnsSuffixesGet !== "function") return
            localSuffixesGroup._loading = true
            var corr = root.rpc.rpcLocalDnsSuffixesGet()
            if (!corr) { localSuffixesGroup._loading = false; return }
            root.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
                localSuffixesGroup._loading = false
                if (!ok) {
                    localSuffixesGroup._loadFailed = !localSuffixesGroup._loaded
                    root.statusLine = root.tr("settings.routing.local-suffixes.load-failed",
                        "Could not load the network name list: ")
                        + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(String(code || "")) : String(code || ""))
                    return
                }
                localSuffixesGroup._take(p)
            })
        }
        function _take(p) {
            localSuffixesGroup._suffixes = (p && p.suffixes) || []
            localSuffixesGroup._offered = (p && p.offered) || []
            localSuffixesGroup._loaded = true
            localSuffixesGroup._loadFailed = false
        }
        function _names() {
            var out = []
            for (var i = 0; i < localSuffixesGroup._suffixes.length; i += 1)
                out.push(String(localSuffixesGroup._suffixes[i].suffix || ""))
            return out
        }
        function _same(a, b) {
            return String(a || "").trim().toLowerCase() === String(b || "").trim().toLowerCase()
        }
        // The list is the machine's and the write replaces it whole: `change`
        // runs on a fresh read, never on the copy shown since the page opened.
        function _mutate(change) {
            if (!localSuffixesGroup._loaded || localSuffixesGroup._saving) return
            if (typeof root.rpc.rpcLocalDnsSuffixesGet !== "function") return
            localSuffixesGroup._saving = true
            var corr = root.rpc.rpcLocalDnsSuffixesGet()
            if (!corr) { localSuffixesGroup._saving = false; return }
            root.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
                if (!ok) {
                    localSuffixesGroup._saving = false
                    root.statusLine = root.tr("settings.routing.local-suffixes.save-failed",
                        "Could not save the network name list: ")
                        + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(String(code || "")) : String(code || ""))
                    return
                }
                localSuffixesGroup._take(p)
                var next = change(localSuffixesGroup._names())
                if (next === null) { localSuffixesGroup._saving = false; return }
                localSuffixesGroup._save(next)
            })
        }
        /// The whole list is sent; the service replaces it and answers with
        /// what it stored.
        function _save(names) {
            if (typeof root.rpc.rpcLocalDnsSuffixesSet !== "function") {
                localSuffixesGroup._saving = false
                return
            }
            var corr = root.rpc.rpcLocalDnsSuffixesSet({ "suffixes": names })
            if (!corr) { localSuffixesGroup._saving = false; return }
            root.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
                localSuffixesGroup._saving = false
                if (ok) {
                    localSuffixesGroup._take(p)
                    root.statusLine = root.tr("settings.routing.local-suffixes.saved",
                        "Network name list saved.")
                    return
                }
                var c = String(code || "")
                root.statusLine = (c === "uac-declined")
                    ? root.tr("settings.routing.local-suffixes.uac-declined",
                        "Administrator approval was declined; the network name list was not saved.")
                    : root.tr("settings.routing.local-suffixes.save-failed",
                        "Could not save the network name list: ")
                        + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(c) : c)
            })
        }
        function _add(name) {
            var added = String(name || "").trim()
            if (added === "") return
            localSuffixesGroup._mutate(function(names) {
                for (var i = 0; i < names.length; i += 1)
                    if (localSuffixesGroup._same(names[i], added)) return null
                names.push(added)
                return names
            })
        }
        function _remove(name) {
            localSuffixesGroup._mutate(function(names) {
                var kept = names.filter(function(n) { return !localSuffixesGroup._same(n, name) })
                return kept.length === names.length ? null : kept
            })
        }
        Component.onCompleted: localSuffixesGroup._load()

        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.local-suffixes.description",
                    "Names under these suffixes belong to the network you are on (a printer, a router, a NAS) and are resolved by that network; routing rules never touch them. One list for every user of this computer; changing it needs an administrator.")
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: localSuffixesGroup._loaded && localSuffixesGroup._suffixes.length === 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.local-suffixes.empty", "The list is empty.")
            }
            RowLayout {
                Layout.fillWidth: true
                visible: localSuffixesGroup._loadFailed
                spacing: root.uiTheme.spacingSm
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    text: root.tr("settings.routing.local-suffixes.not-read",
                        "The network name list could not be read, so it cannot be changed now.")
                }
                ThemedButton {
                    theme: root.uiTheme
                    enabled: !localSuffixesGroup._loading
                    text: root.tr("action.retry", "Try again")
                    onClicked: localSuffixesGroup._load()
                }
            }
            Repeater {
                model: localSuffixesGroup._suffixes
                delegate: RowLayout {
                    id: suffixRow
                    required property int index
                    required property var modelData
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 0
                        Label {
                            Layout.fillWidth: true
                            color: root.textColor
                            elide: Text.ElideRight
                            text: String(suffixRow.modelData.suffix || "")
                        }
                        Label {
                            Layout.fillWidth: true
                            visible: (suffixRow.modelData["covers-rule-hosts"] || []).length > 0
                            color: root.mutedTextColor
                            wrapMode: Text.WordWrap
                            font.pixelSize: root.uiTheme.baseFontSizePx - 2
                            text: root.uiRevision >= 0
                                ? root.tr("settings.routing.local-suffixes.covers-rules",
                                    "covers your rules for {hosts}; those names keep following their rules")
                                    .replace("{hosts}", (suffixRow.modelData["covers-rule-hosts"] || []).join(", "))
                                : ""
                        }
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        flat: true
                        enabled: !localSuffixesGroup._saving
                        text: root.tr("action.delete", "Delete")
                        Accessible.name: text + " " + String(suffixRow.modelData.suffix || "")
                        onClicked: localSuffixesGroup._remove(String(suffixRow.modelData.suffix || ""))
                    }
                }
            }
            Repeater {
                model: localSuffixesGroup._offered
                delegate: RowLayout {
                    id: offerRow
                    required property int index
                    required property var modelData
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    Label {
                        Layout.fillWidth: true
                        color: root.textColor
                        wrapMode: Text.WordWrap
                        text: root.uiRevision >= 0
                            ? root.tr("settings.routing.local-suffixes.offered",
                                "Add {suffix}, offered by {link}")
                                .replace("{suffix}", String(offerRow.modelData.suffix || ""))
                                .replace("{link}", String(offerRow.modelData.link || ""))
                            : ""
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        enabled: localSuffixesGroup._loaded && !localSuffixesGroup._saving
                        text: root.tr("action.add", "Add")
                        icon.source: root.uiIconSource("add")
                        onClicked: localSuffixesGroup._add(offerRow.modelData.suffix)
                    }
                }
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: root.uiTheme.spacingSm
                ThemedTextField {
                    id: suffixAddField
                    property string searchTargetId: "action.local-suffix-add"
                    accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.local-suffixes.add-field", "New suffix") : ""
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    placeholderText: root.tr("settings.routing.local-suffixes.add-field", "New suffix")
                }
                ThemedButton {
                    theme: root.uiTheme
                    enabled: localSuffixesGroup._loaded && !localSuffixesGroup._saving
                        && suffixAddField.text.trim() !== ""
                    text: root.tr("action.add", "Add")
                    icon.source: root.uiIconSource("add")
                    onClicked: {
                        var t = suffixAddField.text.trim()
                        if (t === "") return
                        suffixAddField.text = ""
                        localSuffixesGroup._add(t)
                    }
                }
            }
        }
    }

    // Short names. The OS completes `wiki` to `wiki.corp.example` with the
    // domain a connection announces; one that announces none needs the user to
    // name it. Per-SID, rides route.policy.update.
    GroupBox {
        id: shortNamesGroup
        title: root.tr("settings.routing.short-names.title", "Short names")
        Layout.fillWidth: true

        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.short-names.description",
                    "Work computers are often opened by a short name such as wiki. A work VPN that announces its network domain is picked up automatically. If yours does not, name the domain here.")
            }
            CheckBox {
                id: shortNameCheck
                property string searchTargetId: "setting.settings.routing.short-names.enable"
                Layout.fillWidth: true
                checked: panel.shortNameCompletion
                text: root.tr("settings.routing.short-names.enable",
                    "Complete short names with this domain")
                Accessible.name: text
                onToggled: {
                    // Switching on needs a domain; until one is applied the
                    // box only unlocks the field.
                    if (checked && panel.shortNameSuffix === "") return
                    root.routePolicyController.applyShortNames(checked, panel.shortNameSuffix,
                        panel._shortNamesApplied, panel._shortNamesRefused)
                }
                Connections {
                    target: panel
                    function onShortNameCompletionChanged() {
                        shortNameCheck.checked = panel.shortNameCompletion
                    }
                }
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: root.uiTheme.spacingSm
                enabled: shortNameCheck.checked
                ThemedTextField {
                    id: shortNameSuffixInput
                    property string searchTargetId: "setting.settings.routing.short-names.field"
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    text: panel.shortNameSuffix
                    placeholderText: root.tr("settings.routing.short-names.placeholder",
                        "For example corp.example")
                    Accessible.name: root.tr("settings.routing.short-names.field",
                        "Network domain")
                    onAccepted: shortNameApply.clicked()
                }
                ThemedButton {
                    id: shortNameApply
                    theme: root.uiTheme
                    text: root.tr("action.apply", "Apply")
                    enabled: shortNameSuffixInput.text.trim() !== ""
                        && (shortNameSuffixInput.text.trim() !== panel.shortNameSuffix
                            || !panel.shortNameCompletion)
                    onClicked: root.routePolicyController.applyShortNames(
                        true, shortNameSuffixInput.text.trim(), panel._shortNamesApplied,
                        panel._shortNamesRefused)
                }
            }
        }
    }

    // Auto-rules. A site routed over the additional link usually pulls its
    // images, video and API calls from CDN hosts the user's rules never mention,
    // so the page opens but its media does not. The service can spot those
    // companion domains; this per-SID setting decides what it may then do with
    // the finding. Rides the same route.policy.update channel as leak protection
    // fields (GUI + tray, no elevation).
    GroupBox {
        id: autoRulesGroup
        title: root.tr("settings.routing.auto-rules.title", "Auto-rules")
        Layout.fillWidth: true

        ColumnLayout {
            anchors.fill: parent
            spacing: root.uiTheme.spacingSm

            // Checking the main route. The suggestions screen has a Check
            // button; this is the standing permission to do it unasked, plus
            // what one pass may cost. The service clamps every bound, so a
            // number here can only narrow a pass.
            CheckBox {
                id: primaryProbeAutoCheck
                property string searchTargetId: "setting.settings.routing.primary-probe.auto"
                Layout.fillWidth: true
                text: root.tr("settings.routing.primary-probe.auto",
                    "Check the main connection for new suggestions automatically")
                checked: panel.primaryProbeAuto
                onToggled: {
                    panel.primaryProbeAuto = checked
                    if (typeof root.routePolicyController.applyPrimaryProbeAuto === "function")
                        root.routePolicyController.applyPrimaryProbeAuto(checked)
                }
                Accessible.role: Accessible.CheckBox
                Accessible.name: text
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingMd
                wrapMode: Text.WordWrap
                color: root.mutedTextColor
                text: root.tr("settings.routing.primary-probe.description",
                    "One short connection attempt per address, from the main connection. It answers whether the address is reachable there — not whether the site works there.")
            }
            ThemedButton {
                theme: root.uiTheme
                Layout.leftMargin: root.uiTheme.spacingMd
                text: panel.primaryProbeLimitsExpanded
                    ? root.tr("action.hide-details", "Hide details")
                    : root.tr("settings.routing.primary-probe.limits", "Configure limits")
                onClicked: panel.primaryProbeLimitsExpanded = !panel.primaryProbeLimitsExpanded
                Accessible.role: Accessible.Button
                Accessible.name: text
            }
            GridLayout {
                Layout.fillWidth: true
                Layout.leftMargin: root.uiTheme.spacingMd
                visible: panel.primaryProbeLimitsExpanded
                columns: 2
                columnSpacing: root.uiTheme.spacingSm
                rowSpacing: root.uiTheme.spacingXs

                Label {
                    text: root.tr("settings.routing.primary-probe.timeout", "Wait per address, ms")
                    color: root.textColor
                }
                ThemedSpinBox {
                    property string searchTargetId: "setting.settings.routing.primary-probe.timeout"
                    theme: root.uiTheme
                    from: 300
                    to: 5000
                    stepSize: 100
                    value: panel.primaryProbeTimeoutMs
                    onValueModified: {
                        panel.primaryProbeTimeoutMs = value
                        root.routePolicyController.applyPrimaryProbeLimit(
                            "primary-probe-timeout-ms", value)
                    }
                    Accessible.role: Accessible.SpinBox
                    Accessible.name: root.tr("settings.routing.primary-probe.timeout",
                        "Wait per address, ms")
                }
                Label {
                    text: root.tr("settings.routing.primary-probe.max-targets",
                        "Addresses per check")
                    color: root.textColor
                }
                ThemedSpinBox {
                    property string searchTargetId: "setting.settings.routing.primary-probe.max-targets"
                    theme: root.uiTheme
                    from: 1
                    to: 32
                    value: panel.primaryProbeMaxTargets
                    onValueModified: {
                        panel.primaryProbeMaxTargets = value
                        root.routePolicyController.applyPrimaryProbeLimit(
                            "primary-probe-max-targets", value)
                    }
                    Accessible.role: Accessible.SpinBox
                    Accessible.name: root.tr("settings.routing.primary-probe.max-targets",
                        "Addresses per check")
                }
                Label {
                    text: root.tr("settings.routing.primary-probe.repeat",
                        "Do not re-check the same address for, s")
                    color: root.textColor
                }
                ThemedSpinBox {
                    property string searchTargetId: "setting.settings.routing.primary-probe.repeat"
                    theme: root.uiTheme
                    from: 30
                    to: 86400
                    stepSize: 30
                    value: panel.primaryProbeRepeatSecs
                    onValueModified: {
                        panel.primaryProbeRepeatSecs = value
                        root.routePolicyController.applyPrimaryProbeLimit(
                            "primary-probe-repeat-secs", value)
                    }
                    Accessible.role: Accessible.SpinBox
                    Accessible.name: root.tr("settings.routing.primary-probe.repeat",
                        "Do not re-check the same address for, s")
                }
                ThemedButton {
                    property string searchTargetId: "action.probe-reset"
                    theme: root.uiTheme
                    Layout.columnSpan: 2
                    Layout.alignment: Qt.AlignLeft
                    text: root.tr("settings.routing.primary-probe.reset",
                        "Reset to defaults")
                    // The fields follow the same table the write sends, so the
                    // three boxes and the service cannot disagree afterwards.
                    onClicked: {
                        panel.primaryProbeTimeoutMs = Number(
                            root.routePolicyDefault("primary-probe-timeout-ms"))
                        panel.primaryProbeMaxTargets = Number(
                            root.routePolicyDefault("primary-probe-max-targets"))
                        panel.primaryProbeRepeatSecs = Number(
                            root.routePolicyDefault("primary-probe-repeat-secs"))
                        root.routePolicyController.resetPrimaryProbeLimits()
                    }
                    Accessible.role: Accessible.Button
                    Accessible.name: text
                }
            }

            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                color: root.textColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.auto-rules.label",
                    "Suggested addresses")
            }
            ThemedComboBox {
                id: autoRulesModeCombo
                property string searchTargetId: "setting.settings.routing.auto-rules.label"
                accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.auto-rules.label", "Suggested addresses") : ""
                theme: root.uiTheme
                Layout.fillWidth: true
                Layout.maximumWidth: 460
                model: ListModel {
                    ListElement { slug: "off"; label: "" }
                    ListElement { slug: "suggest"; label: "" }
                    ListElement { slug: "auto"; label: "" }
                }
                textRole: "label"
                function _slugLabel(slug) {
                    if (slug === "off")
                        return root.tr("settings.routing.auto-rules.mode-off", "Off")
                    if (slug === "auto")
                        return root.tr("settings.routing.auto-rules.mode-auto",
                            "Apply automatically")
                    return root.tr("settings.routing.auto-rules.mode-suggest",
                        "Suggest only (default)")
                }
                // The dropdown delegate reads its text through labelResolver, not
                // through the runtime-assigned `label` role.
                labelResolver: function(item) {
                    return item ? autoRulesModeCombo._slugLabel(String(item.slug)) : ""
                }
                function _indexOfSlug(slug) {
                    for (var i = 0; i < autoRulesModeCombo.model.count; i += 1)
                        if (String(autoRulesModeCombo.model.get(i).slug) === slug)
                            return i
                    // Unknown value → "Suggest only", the safe default.
                    return 1
                }
                function _refreshLabels() {
                    var m = autoRulesModeCombo.model
                    for (var i = 0; i < m.count; i += 1)
                        m.setProperty(i, "label", _slugLabel(String(m.get(i).slug)))
                    _syncFromState()
                }
                function _syncFromState() {
                    var idx = _indexOfSlug(String(panel.autoRulesMode))
                    currentIndex = idx
                    displayText = _slugLabel(String(autoRulesModeCombo.model.get(idx).slug))
                }
                Component.onCompleted: _refreshLabels()
                onActivated: {
                    var slug = String(model.get(currentIndex).slug)
                    // Switching TO "auto" needs the user's explicit
                    // confirmation first — it means the app starts writing
                    // rules on its own. Leave `panel.autoRulesMode` untouched
                    // until they confirm; the visual selection is reverted
                    // right away so a cancel does not leave the combo
                    // showing a mode that was never applied.
                    if (slug === "auto" && String(panel.autoRulesMode) !== "auto") {
                        _syncFromState()
                        autoRulesModeConfirmDialog.open()
                        return
                    }
                    displayText = _slugLabel(slug)
                    panel.autoRulesMode = slug
                    if (typeof root.routePolicyController.applyAutoRulesMode === "function")
                        root.routePolicyController.applyAutoRulesMode(slug)
                }
                Connections {
                    target: panel
                    function onAutoRulesModeChanged() { autoRulesModeCombo._syncFromState() }
                }
                Connections {
                    target: root
                    function onUiRevisionChanged() { autoRulesModeCombo._refreshLabels() }
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.auto-rules.note",
                    "A routed site often loads its images and video from other addresses your rules do not list, so the page opens but its content does not. By default NetRuleRouter finds these addresses and offers them in the tray — nothing is added to your rules without your confirmation. “Apply automatically” adds them for you; “Off” stops looking for them altogether.")
            }

            // Offer delivery-shaped names on first sight instead of waiting for
            // them to prove they belong to a site. Faster, less precise — ad and
            // tracking endpoints wear the same shape, so this is opt-in and says
            // so. Service-side setting: rides route.policy.update like the mode.
            CheckBox {
                id: autoRulesEagerCheck
                property string searchTargetId: "setting.settings.routing.auto-rules.eager-label"
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.autoRulesMode !== "off"
                checked: panel.autoRulesEagerDeliveryNames
                text: root.tr("settings.routing.auto-rules.eager-label",
                    "Offer content-delivery domains without waiting for analysis")
                contentItem: Label {
                    text: autoRulesEagerCheck.text
                    leftPadding: autoRulesEagerCheck.indicator.width
                        + autoRulesEagerCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: {
                    panel.autoRulesEagerDeliveryNames = checked
                    if (typeof root.routePolicyController.applyAutoRulesEagerDeliveryNames
                            === "function")
                        root.routePolicyController.applyAutoRulesEagerDeliveryNames(checked)
                }
                Connections {
                    target: panel
                    function onAutoRulesEagerDeliveryNamesChanged() {
                        autoRulesEagerCheck.checked = panel.autoRulesEagerDeliveryNames
                    }
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.autoRulesMode !== "off"
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.auto-rules.eager-note",
                    "Off by default. Content-delivery domains are usually named alike, so this makes media load sooner. Advertising and tracking networks are named alike too, so some of what appears will not be worth routing — review before you accept it.")
            }

            // An added address goes into the rules FILES the routes are linked
            // to as soon as it lands — no toggle. Anything else makes the file
            // disagree with what is enforced within seconds of the user
            // accepting a suggestion, and the next comparison reports it as a
            // divergence they never caused.
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.autoRulesMode !== "off"
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.auto-rules.auto-save-note",
                    "Added addresses are written straight into the rules files your connections are linked to.")
            }
        }
    }

    // DoH/DoT lockdown. Browsers/apps that resolve names over
    // DNS-over-HTTPS/TLS hide their queries from the DNS observer, so routed
    // sites resolved that way slip past leak protection. Blocking known DoH/DoT
    // resolver endpoints forces a plaintext fallback the observer can see. Part A
    // is the per-SID master toggle + scope (rides route.policy.update); Part B is
    // the shared machine-wide resolver baseline editor (privileged doh.resolvers.*).
    GroupBox {
        id: dohLockdownGroup
        title: root.tr("settings.routing.doh-lockdown.title", "Block browser DoH/DoT")
        Layout.fillWidth: true

        // Part B editor state. `_dohMaster` is the authoritative JS array of rows
        // ({kind, target, comment, enabled, uid}); `dohResolverModel` is the
        // FILTERED, virtualised view the ListView renders. Row identity travels on
        // a stable `uid` so per-row edits map back to the master array regardless
        // of the active filter.
        property var _dohMaster: []
        // The wire rows the editor opened with: a save lays the edits made
        // since over a fresh read instead of sending this copy back.
        property var _dohBase: []
        property int _dohNextUid: 1
        property bool _dohLoaded: false
        property bool _dohLoading: false
        property bool _dohLoadFailed: false
        property bool _dohSaving: false
        property string _dohFilter: ""

        // A hostname never holds ':', an IPv6 literal always does. The service
        // re-validates and normalises either way.
        function _dohDetectKind(v) {
            var t = String(v || "").trim()
            return (/^\d{1,3}(\.\d{1,3}){3}$/.test(t) || t.indexOf(":") >= 0) ? "ip" : "host"
        }
        function _dohRowMatchesFilter(row) {
            var f = String(dohLockdownGroup._dohFilter || "").toLowerCase()
            if (f === "") return true
            return String(row.target || "").toLowerCase().indexOf(f) >= 0
                || String(row.comment || "").toLowerCase().indexOf(f) >= 0
        }
        function _dohRebuildVisible() {
            dohResolverModel.clear()
            var arr = dohLockdownGroup._dohMaster
            for (var i = 0; i < arr.length; i += 1) {
                if (!dohLockdownGroup._dohRowMatchesFilter(arr[i])) continue
                dohResolverModel.append({
                    "uid": arr[i].uid,
                    "kind": String(arr[i].kind || "host"),
                    "target": String(arr[i].target || ""),
                    "comment": String(arr[i].comment || ""),
                    "rowEnabled": arr[i].enabled !== false
                })
            }
        }
        function _dohIndexByUid(uid) {
            var arr = dohLockdownGroup._dohMaster
            for (var i = 0; i < arr.length; i += 1)
                if (arr[i].uid === uid) return i
            return -1
        }
        function _dohNormalizeList(list) {
            var arr = []
            for (var i = 0; i < list.length; i += 1) {
                arr.push({
                    "uid": dohLockdownGroup._dohNextUid++,
                    "kind": String(list[i]["target-kind"] || "host"),
                    "target": String(list[i]["target"] || ""),
                    "comment": String(list[i]["comment"] || ""),
                    "enabled": list[i]["enabled"] !== false
                })
            }
            return arr
        }
        function _dohLoad() {
            if (dohLockdownGroup._dohLoading) return
            var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
            if (bridge === null || typeof bridge.rpcDohResolversGet !== "function") return
            dohLockdownGroup._dohLoading = true
            var corr = bridge.rpcDohResolversGet()
            if (!corr) { dohLockdownGroup._dohLoading = false; return }
            root.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
                dohLockdownGroup._dohLoading = false
                if (!ok) {
                    dohLockdownGroup._dohLoadFailed = true
                    root.statusLine = root.tr("settings.routing.doh-lockdown.resolvers.load-failed",
                        "Could not load the resolver list: ")
                        + ((typeof root.ipcErrorLabel === "function")
                            ? root.ipcErrorLabel(String(code || "")) : String(code || ""))
                    return
                }
                dohLockdownGroup._dohTake((p && p.resolvers) || [])
                dohLockdownGroup._dohLoadFailed = false
                dohLockdownGroup._dohLoaded = true
            })
        }
        function _dohTake(list) {
            dohLockdownGroup._dohBase = list
            dohLockdownGroup._dohMaster = dohLockdownGroup._dohNormalizeList(list)
            dohLockdownGroup._dohRebuildVisible()
        }
        function _dohWire(arr) {
            var out = []
            for (var i = 0; i < arr.length; i += 1) {
                out.push({
                    "target-kind": String(arr[i].kind || "host"),
                    "target": String(arr[i].target || ""),
                    "comment": String(arr[i].comment || ""),
                    "enabled": arr[i].enabled !== false
                })
            }
            return out
        }
        // The list is the machine's and the write replaces it whole, so it is
        // built from a fresh read; nothing is sent from a list never read.
        function _dohSave() {
            if (!dohLockdownGroup._dohLoaded || dohLockdownGroup._dohSaving) return
            var bridge = (typeof nrrNativeBridge !== "undefined") ? nrrNativeBridge : null
            if (bridge === null || typeof bridge.rpcDohResolversSet !== "function"
                    || typeof bridge.rpcDohResolversGet !== "function") return
            dohLockdownGroup._dohSaving = true
            var readCorr = bridge.rpcDohResolversGet()
            if (!readCorr) { dohLockdownGroup._dohSaving = false; return }
            root.rpc.registerRpcCallback(readCorr, function(readOk, fresh, readCode, readMsg) {
                if (!readOk) {
                    dohLockdownGroup._dohSaving = false
                    root.statusLine = root.tr("settings.routing.doh-lockdown.resolvers.save-failed",
                        "Could not save the resolver list: ")
                        + ((typeof root.ipcErrorLabel === "function")
                            ? root.ipcErrorLabel(String(readCode || "")) : String(readCode || ""))
                    return
                }
                var next = Pure.dohResolversRebase(dohLockdownGroup._dohBase,
                    dohLockdownGroup._dohWire(dohLockdownGroup._dohMaster),
                    (fresh && fresh.resolvers) || [])
                var payload = { "resolvers": next.resolvers }
                if (next.removed) payload["drop-seeded"] = true
                dohLockdownGroup._dohSend(bridge, payload)
            })
        }
        function _dohSend(bridge, payload) {
            var corr = bridge.rpcDohResolversSet(JSON.stringify(payload))
            if (!corr) { dohLockdownGroup._dohSaving = false; return }
            root.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
                dohLockdownGroup._dohSaving = false
                if (ok) {
                    root.statusLine = root.tr("settings.routing.doh-lockdown.resolvers.saved",
                        "Resolver list saved.")
                    // Reflect the stored (validated / normalised) list.
                    dohLockdownGroup._dohTake((p && p.resolvers) || [])
                    return
                }
                var c = String(code || "")
                if (c === "uac-declined") {
                    root.statusLine = root.tr("settings.routing.doh-lockdown.resolvers.uac-declined",
                        "Administrator approval was declined; the resolver list was not saved.")
                } else {
                    root.statusLine = root.tr("settings.routing.doh-lockdown.resolvers.save-failed",
                        "Could not save the resolver list: ")
                        + ((typeof root.ipcErrorLabel === "function") ? root.ipcErrorLabel(c) : c)
                }
            })
        }

        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            SettingFocusBanner {
                id: dohFocusBanner
                root: panel.root
                visible: panel._focusId === "doh-lockdown"
                title: root.uiRevision >= 0 ? root.tr("tray.block-notice.title", "Connection blocked") : ""
                headline: root.uiRevision >= 0 && visible ? panel._focusHeadline() : ""
                details: root.uiRevision >= 0 && visible ? panel._focusDetails() : ""
                whatItDoes: root.uiRevision >= 0
                    ? root.tr("settings.routing.focus.doh-lockdown.what",
                        "Blocks known encrypted-DNS endpoints so domain rules can observe system DNS. A browser using strict encrypted DNS may need its DNS settings changed before sites open.")
                    : ""
                whenSafe: root.uiRevision >= 0
                    ? root.tr("settings.routing.focus.doh-lockdown.when-safe",
                        "To restore DNS without bypassing domain rules, configure the browser to use system DNS. Disabling this block may let name lookups bypass your rules; it does not confirm that the additional connection works.")
                    : ""
                onDismissed: panel._focusId = ""
            }

            // ── Part A: automatic by default ──
            DnsCompatibilityCard {
                property string searchTargetId: "setting.settings.routing.dns-compatibility.title"
                root: panel.root
            }
            CheckBox {
                id: dohAutoCheck
                property string searchTargetId: "setting.settings.routing.doh-lockdown.auto-label"
                readonly property string searchFallbackTargetId: panel.dohLockdownAuto ? dohEnableCheck.searchTargetId : ""
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                checked: panel.dohLockdownAuto
                text: root.tr("settings.routing.doh-lockdown.auto-label",
                    "Decide automatically (recommended)")
                contentItem: Label {
                    text: dohAutoCheck.text
                    leftPadding: dohAutoCheck.indicator.width + dohAutoCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                    font.bold: true
                }
                onToggled: {
                    // Taking the decision over keeps what applies right now.
                    var enabled = checked || typeof panel.dohLockdownEffective !== "boolean"
                        ? panel.dohLockdownEnabled : panel.dohLockdownEffective
                    panel.dohLockdownEffective = null
                    panel.dohLockdownAuto = checked
                    panel.dohLockdownEnabled = enabled
                    if (typeof root.routePolicyController.applyDohLockdownChoice === "function")
                        root.routePolicyController.applyDohLockdownChoice(checked, enabled)
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.doh-lockdown.auto-note",
                    "Blocks encrypted DNS in browsers while your rules need to see site names, so the sites you route or block are seen and handled. Turn this off to set the blocking by hand.")
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                color: root.textColor
                wrapMode: Text.WordWrap
                text: {
                    if (root.uiRevision < 0) return ""
                    switch (panel.dohLockdownStatus) {
                    case "auto-on": return root.tr("settings.routing.doh-lockdown.auto-on",
                        "On: your rules route or block sites by name.")
                    case "auto-off": return root.tr("settings.routing.doh-lockdown.auto-off",
                        "Off: none of your rules needs site names.")
                    case "manual-disabled": return root.tr("settings.routing.doh-lockdown.manual-disabled",
                        "Blocking inactive: disabled manually.")
                    case "manual-always": return root.tr("settings.routing.doh-lockdown.manual-always",
                        "Blocking active: manual choice applies at all times.")
                    case "manual-protected": return root.tr("settings.routing.doh-lockdown.manual-protected",
                        "Blocking active: manual choice, leak protection is on.")
                    case "manual-waiting": return root.tr("settings.routing.doh-lockdown.manual-waiting",
                        "Blocking inactive: manual choice applies only while leak protection is on.")
                    default: return root.tr("settings.routing.doh-lockdown.unconfirmed",
                        "Blocking state has not been confirmed by the service.")
                    }
                }
            }

            // ── Part A: per-SID master toggle (hand-set) ──
            CheckBox {
                id: dohEnableCheck
                property string searchTargetId: "setting.settings.routing.doh-lockdown.label"
                visible: !panel.dohLockdownAuto
                SettingFocusHighlight {
                    theme: root.uiTheme
                    shown: panel._focusHighlightId === "doh-lockdown"
                }
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                checked: panel.dohLockdownEnabled
                text: root.tr("settings.routing.doh-lockdown.label", "Block browser DoH/DoT")
                contentItem: Label {
                    text: dohEnableCheck.text
                    leftPadding: dohEnableCheck.indicator.width + dohEnableCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                    font.bold: true
                }
                onToggled: {
                    panel.dohLockdownEffective = null
                    panel.dohLockdownEnabled = checked
                    if (typeof root.routePolicyController.applyDohLockdownChoice === "function")
                        root.routePolicyController.applyDohLockdownChoice(false, checked)
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.doh-lockdown.note",
                    "Blocks known encrypted-DNS endpoints. A browser using strict encrypted DNS may stop resolving sites instead of switching to system DNS. Configure that browser to use system DNS; keep the additional-route rule in place.")
            }

            // ── Part A: scope selector (gated on the master toggle) ──
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: panel.dohLockdownManual
                color: root.textColor
                wrapMode: Text.WordWrap
                text: root.tr("settings.routing.doh-lockdown.scope-label", "When to apply")
            }
            ThemedComboBox {
                id: dohScopeCombo
                property string searchTargetId: "setting.settings.routing.doh-lockdown.scope-label"
                accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.doh-lockdown.scope-label", "When to apply") : ""
                theme: root.uiTheme
                visible: panel.dohLockdownManual
                Layout.fillWidth: true
                Layout.maximumWidth: 460
                model: ListModel {
                    ListElement { slug: "leak-protection-only"; label: "" }
                    ListElement { slug: "always"; label: "" }
                }
                textRole: "label"
                function _slugLabel(slug) {
                    return root.tr("settings.routing.doh-lockdown.scope-" + slug,
                        slug === "always"
                            ? "Always"
                            : "Only while leak protection is active (recommended)")
                }
                function _indexOfSlug(slug) {
                    for (var i = 0; i < dohScopeCombo.model.count; i += 1)
                        if (String(dohScopeCombo.model.get(i).slug) === slug)
                            return i
                    return 0
                }
                function _refreshLabels() {
                    var m = dohScopeCombo.model
                    for (var i = 0; i < m.count; i += 1)
                        m.setProperty(i, "label", _slugLabel(String(m.get(i).slug)))
                    _syncFromState()
                }
                function _syncFromState() {
                    currentIndex = _indexOfSlug(String(panel.dohLockdownScope))
                    displayText = _slugLabel(String(panel.dohLockdownScope))
                }
                Component.onCompleted: _refreshLabels()
                onActivated: {
                    var slug = String(model.get(currentIndex).slug)
                    displayText = _slugLabel(slug)
                    panel.dohLockdownEffective = null
                    panel.dohLockdownScope = slug
                    if (typeof root.routePolicyController.applyDohLockdownScope === "function")
                        root.routePolicyController.applyDohLockdownScope(slug)
                }
                Connections {
                    target: panel
                    function onDohLockdownScopeChanged() { dohScopeCombo._syncFromState() }
                }
                Connections {
                    target: root
                    function onUiRevisionChanged() { dohScopeCombo._refreshLabels() }
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.dohLockdownManual
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: (root.uiRevision >= 0 && String(panel.dohLockdownScope) === "always")
                    ? root.tr("settings.routing.doh-lockdown.scope-always-note",
                        "Blocks known encrypted-DNS endpoints even when leak protection is off. Browsers using strict encrypted DNS may need their DNS settings changed.")
                    : root.tr("settings.routing.doh-lockdown.scope-leak-protection-only-note",
                        "Blocks known encrypted-DNS endpoints while leak protection is set to Routed sites or Everything. With protection off, this manual scope does not block them.")
            }

            // ── Part A: details disclosure ──
            ThemedButton {
                property string searchTargetId: "action.doh-manage"
                theme: root.uiTheme
                flat: true
                visible: panel.dohLockdownShown
                Layout.leftMargin: root.uiTheme.spacingSm
                text: root.routingDohLockdownDetailsExpanded
                    ? root.tr("action.hide-details", "Hide details")
                    : root.tr("action.show-details", "Show details")
                onClicked: root.routingDohLockdownDetailsExpanded = !root.routingDohLockdownDetailsExpanded
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                visible: panel.dohLockdownShown && root.routingDohLockdownDetailsExpanded
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.doh-lockdown.details",
                    "Blocking denies connections to the known DoH/DoT endpoints listed below. Browsers that support fallback can then use system DNS. Strict encrypted DNS may instead fail: configure that browser to use system DNS. A blocked resolver address alone does not prove why a particular site failed. The additional-route rule and leak protection remain in force.")
            }

            // ── Part B: resolver-list editor disclosure ──
            ThemedButton {
                theme: root.uiTheme
                flat: true
                visible: panel.dohLockdownShown
                Layout.leftMargin: root.uiTheme.spacingSm
                text: root.routingDohEditorExpanded
                    ? root.tr("settings.routing.doh-lockdown.resolvers.hide", "Hide resolver list")
                    : root.tr("settings.routing.doh-lockdown.resolvers.manage", "Manage resolver list")
                onClicked: {
                    root.routingDohEditorExpanded = !root.routingDohEditorExpanded
                    if (root.routingDohEditorExpanded && !dohLockdownGroup._dohLoaded)
                        dohLockdownGroup._dohLoad()
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                visible: panel.dohLockdownShown && root.routingDohEditorExpanded
                spacing: root.uiTheme.spacingSm

                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    color: root.uiTheme.colorWarning
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: root.tr("settings.routing.doh-lockdown.resolvers.requires-admin",
                        "This is a shared, machine-wide list. Saving changes requires administrator approval.")
                }
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: root.tr("settings.routing.doh-lockdown.resolvers.description",
                        "Endpoints blocked when the lockdown is active. Add a public resolver by IP address or hostname; untick a row to keep it in the list but stop blocking it.")
                }

                ThemedTextField {
                    id: dohFilterField
                    accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.doh-lockdown.resolvers.filter", "Filter by address or note…") : ""
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    placeholderText: root.tr("settings.routing.doh-lockdown.resolvers.filter",
                        "Filter by address or note…")
                    onTextChanged: {
                        dohLockdownGroup._dohFilter = text
                        dohLockdownGroup._dohRebuildVisible()
                    }
                }

                ListView {
                    id: dohResolverList
                    Layout.fillWidth: true
                    Layout.preferredHeight: 260
                    clip: true
                    boundsBehavior: Flickable.StopAtBounds
                    ScrollBar.vertical: ScrollBar {}
                    model: ListModel { id: dohResolverModel }
                    delegate: RowLayout {
                        id: dohRow
                        required property int index
                        required property int uid
                        required property string kind
                        required property string target
                        required property string comment
                        required property bool rowEnabled
                        width: dohResolverList.width
                        spacing: root.uiTheme.spacingSm

                        CheckBox {
                            id: dohRowCheck
                            checked: dohRow.rowEnabled
                            onToggled: {
                                var idx = dohLockdownGroup._dohIndexByUid(dohRow.uid)
                                if (idx >= 0) {
                                    dohLockdownGroup._dohMaster[idx].enabled = checked
                                    dohResolverModel.setProperty(dohRow.index, "rowEnabled", checked)
                                }
                            }
                            Accessible.name: dohRow.target
                        }
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 0
                            Label {
                                Layout.fillWidth: true
                                color: root.textColor
                                elide: Text.ElideRight
                                text: dohRow.target
                                    + "  ·  " + (dohRow.kind === "ip"
                                        ? root.tr("settings.routing.doh-lockdown.resolvers.kind-ip", "IP")
                                        : root.tr("settings.routing.doh-lockdown.resolvers.kind-host", "Host"))
                            }
                            Label {
                                Layout.fillWidth: true
                                visible: dohRow.comment !== ""
                                color: root.mutedTextColor
                                elide: Text.ElideRight
                                font.pixelSize: root.uiTheme.baseFontSizePx - 2
                                text: dohRow.comment
                            }
                        }
                        ThemedButton {
                            theme: root.uiTheme
                            flat: true
                            text: root.tr("settings.routing.doh-lockdown.resolvers.remove", "Remove")
                            onClicked: {
                                var idx = dohLockdownGroup._dohIndexByUid(dohRow.uid)
                                if (idx >= 0) {
                                    dohLockdownGroup._dohMaster.splice(idx, 1)
                                    dohLockdownGroup._dohRebuildVisible()
                                }
                            }
                        }
                    }
                    Label {
                        anchors.centerIn: parent
                        width: parent.width - 2 * root.uiTheme.spacingMd
                        visible: dohResolverModel.count === 0
                        horizontalAlignment: Text.AlignHCenter
                        color: root.mutedTextColor
                        wrapMode: Text.WordWrap
                        text: dohLockdownGroup._dohLoading
                            ? root.tr("settings.routing.doh-lockdown.resolvers.loading", "Loading…")
                            : dohLockdownGroup._dohLoadFailed
                                ? root.tr("settings.routing.doh-lockdown.resolvers.not-read",
                                    "The resolver list could not be read, so it cannot be changed now.")
                                : root.tr("settings.routing.doh-lockdown.resolvers.empty",
                                    "No resolvers in the list.")
                    }
                }
                ThemedButton {
                    theme: root.uiTheme
                    visible: dohLockdownGroup._dohLoadFailed && !dohLockdownGroup._dohLoading
                    text: root.tr("action.retry", "Try again")
                    onClicked: dohLockdownGroup._dohLoad()
                }

                // ── Part B: add-a-row form ──
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    ThemedTextField {
                        id: dohAddTarget
                        property string searchTargetId: "action.resolver-add"
                        accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.doh-lockdown.resolvers.add-target", "IP address or hostname") : ""
                        theme: root.uiTheme
                        Layout.fillWidth: true
                        placeholderText: root.tr("settings.routing.doh-lockdown.resolvers.add-target",
                            "IP address or hostname")
                    }
                    ThemedTextField {
                        id: dohAddComment
                        accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.doh-lockdown.resolvers.add-comment", "Note (provider / country)") : ""
                        theme: root.uiTheme
                        Layout.fillWidth: true
                        placeholderText: root.tr("settings.routing.doh-lockdown.resolvers.add-comment",
                            "Note (provider / country)")
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        enabled: dohLockdownGroup._dohLoaded && !dohLockdownGroup._dohSaving
                            && dohAddTarget.text.trim() !== ""
                        text: root.tr("settings.routing.doh-lockdown.resolvers.add", "Add")
                        icon.source: root.uiIconSource("add")
                        onClicked: {
                            var t = dohAddTarget.text.trim()
                            if (t === "") return
                            dohLockdownGroup._dohMaster.push({
                                "uid": dohLockdownGroup._dohNextUid++,
                                "kind": dohLockdownGroup._dohDetectKind(t),
                                "target": t,
                                "comment": dohAddComment.text.trim(),
                                "enabled": true
                            })
                            dohAddTarget.text = ""
                            dohAddComment.text = ""
                            dohLockdownGroup._dohRebuildVisible()
                        }
                    }
                }

                // ── Part B: save ──
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    Item { Layout.fillWidth: true }
                    ThemedButton {
                        property string searchTargetId: "action.resolver-save"
                        theme: root.uiTheme
                        enabled: dohLockdownGroup._dohLoaded && !dohLockdownGroup._dohSaving
                        text: root.tr("settings.routing.doh-lockdown.resolvers.save",
                            "Save resolver list")
                        icon.source: root.uiIconSource("save")
                        onClicked: dohLockdownGroup._dohSave()
                    }
                }
            }
        }
    }

    // Relocated from Diagnostics & Logs: machine-wide,
    // admin-gated routing policy (rule-enforcement scope + pause/stop
    // disposition) grouped under ONE shield header. Apply-on-change via the
    // shared clobber-safe service-stability writer (no draft/Save flow).
    GroupBox {
        Layout.fillWidth: true
        title: root.tr("settings.routing.system-level.title",
            "System-level routing (requires administrator)")
        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingMd

            // Every control in this group writes the shared service-stability
            // config, so the whole group stands down together.
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: !panel.stabilitySupported
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.platformUnsupportedText
            }

            // ── Who may change the rules at all (rule-edit lock) ──
            ColumnLayout {
                Layout.fillWidth: true
                visible: panel.stabilitySupported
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
                        text: root.tr("settings.routing.rule-lock.heading",
                            "Who can change the rules")
                        font.pixelSize: root.uiTheme.baseFontSizePx
                        font.bold: true
                    }
                }
                CheckBox {
                    id: allowRuleEditsCheck
                    property string searchTargetId: "setting.settings.routing.rule-lock.allow.label"
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    text: root.tr("settings.routing.rule-lock.allow.label",
                        "Allow users to change routing rules")
                    // A click writes `checked` directly and destroys a plain
                    // binding, so the window flag is re-asserted through a
                    // Binding element and, on a refused write, explicitly from
                    // the apply callback.
                    Binding {
                        target: allowRuleEditsCheck
                        property: "checked"
                        value: root.allowUserRuleEdits
                    }
                    onToggled: panel._applyAllowUserRuleEdits(checked)
                    contentItem: Label {
                        text: allowRuleEditsCheck.text
                        leftPadding: allowRuleEditsCheck.indicator.width
                            + allowRuleEditsCheck.spacing
                        color: root.textColor
                        wrapMode: Text.WordWrap
                        verticalAlignment: Text.AlignVCenter
                    }
                    Accessible.role: Accessible.CheckBox
                    Accessible.name: text
                    ToolTip.visible: hovered
                    ToolTip.delay: 400
                    ToolTip.text: root.tr("settings.routing.rule-lock.allow.tooltip",
                        "On (default): anyone signed in to this computer can add, edit and apply their own routing rules. Turn it off on company laptops so only an administrator changes the rules. Pausing routing and the connection settings (which connections are used, where everything else goes, leak protection) stay with each user.")
                }
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    Layout.leftMargin: root.uiTheme.spacingLg
                    text: root.tr("settings.routing.rule-lock.help",
                        "Affects the whole machine and needs administrator approval. While it is off, the Rules view is read-only for everyone: viewing, searching and exporting still work, but adding, editing, applying, importing and resetting to the baseline are turned off. The background service refuses the change as well, so the lock does not depend on this window.")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                }
            }

            // ── When routing rules are enforced (rule-scope) ──
            ColumnLayout {
                Layout.fillWidth: true
                visible: panel.stabilitySupported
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
                        text: root.tr("settings.diagnostics.rule-scope.heading",
                            "When routing rules are enforced")
                        font.pixelSize: root.uiTheme.baseFontSizePx
                        font.bold: true
                    }
                }
                CheckBox {
                    property string searchTargetId: "setting.settings.diagnostics.rule-scope.service-driven.label"
                    text: root.tr("settings.diagnostics.rule-scope.service-driven.label",
                        "Keep enforcing while the service runs (even when the app is closed)")
                    checked: panel.ruleScopeServiceDriven
                    onToggled: {
                        if (checked !== panel.ruleScopeServiceDriven)
                            panel._applyRuleScope(checked)
                    }
                    ToolTip.visible: hovered
                    ToolTip.delay: 400
                    ToolTip.text: root.tr("settings.diagnostics.rule-scope.service-driven.tooltip",
                        "On (default): the service enforces your rules continuously — from boot, even with no window or tray icon open — until the service is stopped. Best for always-on or managed/business setups. Off: rules apply only while the app or tray is running; fully exiting the app removes every added route and returns the network to normal.")
                }
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    Layout.leftMargin: root.uiTheme.spacingLg
                    text: root.tr("settings.diagnostics.rule-scope.help",
                        "Affects the whole machine and needs administrator approval. On = always-on (managed/business deployments). Off = active only while you keep the app open. Stopping the service always clears the routes.")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                }
            }

            // ── When routing is paused or the service stops (stop-policy) ──
            ColumnLayout {
                Layout.fillWidth: true
                visible: panel.stabilitySupported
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
                        text: root.tr("settings.diagnostics.routing-stop.heading",
                            "When routing is paused or the service stops")
                        font.pixelSize: root.uiTheme.baseFontSizePx
                        font.bold: true
                    }
                }
                CheckBox {
                    property string searchTargetId: "setting.settings.diagnostics.routing-stop.persist.label"
                    text: root.tr("settings.diagnostics.routing-stop.persist.label",
                        "Keep rule routes on the additional adapter after pause/stop (route persistence, not leak protection)")
                    checked: panel.routingStopPolicy === "persist"
                    onToggled: panel._applyStopPolicy(checked)
                    ToolTip.visible: hovered
                    ToolTip.delay: 400
                    ToolTip.text: root.tr("settings.diagnostics.routing-stop.persist.tooltip",
                        "Default (off): full teardown — every route is removed and ALL traffic returns to your main connection; matched sites stop using the additional adapter. Turn ON to keep the matched routes on the additional adapter — useful for a work/corporate additional adapter, so you keep reaching corporate resources while general routing is paused; for a general-purpose additional adapter leave it off so everything returns to your main connection. NetRuleRouter's own extra routes are still removed either way. Leak-protection blocks are removed on pause and on a normal stop, so a paused or stopped service does not keep you locked out.")
                }
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    Layout.leftMargin: root.uiTheme.spacingLg
                    text: root.tr("settings.diagnostics.routing-stop.help",
                        "Applies to both “safe disable”/pause and stopping the service. Affects the whole machine and needs administrator approval. Note: simply closing the app keeps routing active because the background service keeps running — use Stop service (or Disable) to turn routing off.")
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                }
            }
        }
    }

    // Hosts-file affordances relocated to their own
    // group at the very bottom of the page (out of "Leak protection"): the
    // hosts-bypass resolution toggle and the OS hosts-file path/open-folder
    // row. The whole group hides when the OS hosts file carries only comments
    // and blank lines (`hostsFileHasEntries === false`) — a stock hosts file
    // has no real mappings, so these controls would be meaningless noise; any
    // real mapping entry reveals the group (`panel.hostsFileHasEntries`).
    GroupBox {
        Layout.fillWidth: true
        title: root.tr("settings.routing.hosts-group.title", "Hosts file")
        visible: panel.hostsFileHasEntries
        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: root.uiTheme.spacingSm

            // Hosts-bypass: resolve rule domains directly against the
            // upstream DNS server so a local hosts/adblock loopback pin cannot
            // starve a routed site of its public IP (an adblock entry pinning
            // it to `127.0.0.1`). Per-SID `resolve-hosts-bypass`,
            // default ON. Affects rule-host resolution in both modes. General
            // resolution setting — NOT gated on leak protection.
            CheckBox {
                id: hostsBypassCheck
                property string searchTargetId: "setting.settings.routing.hosts-bypass.label"
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                checked: panel.resolveHostsBypass
                text: root.tr("settings.routing.hosts-bypass.label",
                    "Resolve routed domains bypassing the hosts file")
                contentItem: Label {
                    text: hostsBypassCheck.text
                    leftPadding: hostsBypassCheck.indicator.width + hostsBypassCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: {
                    panel.resolveHostsBypass = checked
                    if (typeof root.routePolicyController.applyResolveHostsBypass === "function")
                        root.routePolicyController.applyResolveHostsBypass(checked)
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingSm
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                font.pixelSize: root.uiTheme.baseFontSizePx - 1
                text: root.tr("settings.routing.hosts-bypass.note",
                    "On (default): routed domains are resolved directly against your DNS server, so a local hosts/adblock entry pinning a routed site to 127.0.0.1 cannot silently disable its routing. Turn off only if you rely on hosts-file overrides for the sites you route.")
            }

            // P2c — reveal the OS hosts file location so a
            // user hitting "my rule host resolves only to 127.0.0.1" (a hosts
            // entry shadowing the domain, see the bypass toggle above) can
            // find and inspect/edit it themselves. Path comes from Rust via
            // `root.platformProfile.hostsFilePath` — never branch on
            // Qt.platform.os here. Hidden entirely if the context is old and
            // doesn't carry the field yet.
            ColumnLayout {
                Layout.fillWidth: true
                visible: root.uiRevision >= 0
                    ? !!(root.platformProfile && root.platformProfile.hostsFilePath)
                    : false
                spacing: root.uiTheme.spacingXs

                Label {
                    Layout.fillWidth: true
                    Layout.topMargin: root.uiTheme.spacingSm
                    color: root.textColor
                    text: root.tr("settings.routing.hosts-file.label", "OS hosts file")
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: root.uiTheme.spacingSm
                    ThemedTextField {
                        id: hostsFilePathField
                        accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.routing.hosts-file.label", "OS hosts file") : ""
                        theme: root.uiTheme
                        Layout.fillWidth: true
                        readOnly: true
                        selectByMouse: true
                        text: root.uiRevision >= 0
                            ? (root.platformProfile && root.platformProfile.hostsFilePath
                                ? root.platformProfile.hostsFilePath : "")
                            : ""
                    }
                    ThemedButton {
                        theme: root.uiTheme
                        text: root.tr("action.open-folder", "Open folder")
                        icon.source: root.uiIconSource("open-file")
                        enabled: hostsFilePathField.text.length > 0
                        onClicked: {
                            var url = panel._hostsFolderUrl(hostsFilePathField.text)
                            if (url) root.openOwnFolder(url)
                        }
                    }
                }
                Label {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 0
                    color: root.mutedTextColor
                    wrapMode: Text.WordWrap
                    font.pixelSize: root.uiTheme.baseFontSizePx - 1
                    text: root.tr("settings.routing.hosts-file.note",
                        "The OS hosts file can redirect or block a hostname before NetRuleRouter sees it (ad-block lists often map hosts to 127.0.0.1). NetRuleRouter never edits it — open the folder to inspect or edit it yourself (requires administrator).")
                }
            }
        }
    }

    ApplyFailurePolicySettings {
        root: panel.root
        Layout.fillWidth: true
    }

    RetentionSettings {
        root: panel.root
        Layout.fillWidth: true
    }

    // "Apply automatically" starts unattended writes to the user's rules
    // files, so it is the one auto-rules mode that asks first. A cancel
    // re-syncs the combo from `panel.autoRulesMode`, which was never
    // touched, so it snaps back to whatever was selected before the click.
    AutoRulesModeConfirmDialog {
        id: autoRulesModeConfirmDialog
        ownerRoot: root
        onConfirmed: {
            autoRulesModeCombo.displayText = autoRulesModeCombo._slugLabel("auto")
            panel.autoRulesMode = "auto"
            if (typeof root.routePolicyController.applyAutoRulesMode === "function")
                root.routePolicyController.applyAutoRulesMode("auto")
        }
        onCancelled: autoRulesModeCombo._syncFromState()
    }
}
