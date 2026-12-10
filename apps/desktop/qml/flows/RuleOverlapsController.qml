import QtQuick 2.15
import "../lib/pure.js" as Pure
import "../lib/rules.js" as Rules

// Non-visual controller for OVERLAPS: rules of the two routes that claim the
// same hosts. The narrower rule already wins; this screen lets the user see
// which one and confirm it, or send those hosts over the other route.
//
// The pairs and their winners come from Rust (`find_route_overlaps`, through
// `local.rules-overlaps`) over the rules on screen, so an edit shows here
// before it is applied. Every change is an ordinary edit of the rules list,
// applied through the usual review.
QtObject {
    id: ruleOverlapsController

    property var root

    /// Pairs from the last `local.rules-overlaps` pass.
    property var overlaps: []
    /// "none" before the first pass, "ok" or "error" after: an empty list
    /// means "no overlaps" only when the pass succeeded.
    property string loadState: "none"
    property bool confirmationRejected: false
    property var _validateSendOver: null
    readonly property bool canSendOverCurrentPairs: _validateSendOver !== null && loadState === "ok"
    property string revokeState: "idle" // idle, pending, unknown, failed
    property string revokeKey: ""
    property string revokeMessage: ""
    property bool revokeOutcomeUncertain: false
    property bool _ownEditsReadyToSettle: false
    readonly property bool suppressSignatureSnapshots: revokeState === "pending" || revokeOutcomeUncertain
    readonly property bool revokeBusy: revokeState === "pending"

    function invalidateSendOver() { _validateSendOver = null }
    /// Address conflicts in the applied rules, from the service snapshot.
    readonly property var conflicts: root && root.uiRevision >= 0
        ? (root.routingState.ruleConflicts || []) : []

    readonly property int pendingCount: root && root.uiRevision >= 0 ? _pending().length : 0

    /// Rules saved from the dialog and the subdomain setting at each edit.
    property var _ownEdits: []
    // Exact overlap keys explicitly reopened while this batch is pending.
    property var _reopenedDuringOwnEdits: []

    /// A rule saved from the rule dialog: the exceptions it makes are settled
    /// by the next pass that has read it.
    function noteOwnEdit(ruleId) {
        var id = String(ruleId || "")
        var includeSubdomains = root.prefs.routeIncludeSubdomains !== false
        if (id !== "" && !_ownEdits.some(edit => edit.id === id && edit.includeSubdomains === includeSubdomains))
            _ownEdits = _ownEdits.concat([{ id: id, includeSubdomains: includeSubdomains }])
        _ownEditsReadyToSettle = false
    }

    /// `fresh` is false for a pass that read the rules before a later edit; it
    /// must not settle that edit's pairs, which it may not have seen.
    function update(list, fresh, ok, validateSendOver) {
        loadState = ok === false ? "error" : "ok"
        _validateSendOver = fresh !== false && ok !== false && typeof validateSendOver === "function"
            && validateSendOver() ? validateSendOver : null
        overlaps = list || []
        _ownEditsReadyToSettle = fresh !== false && ok !== false
            && !(typeof validateSendOver === "function" && !_validateSendOver)
        _settleOwnEdits()
    }

    function _settleOwnEdits() {
        if (!_ownEditsReadyToSettle || revokeState === "pending" || revokeState === "unknown"
                || _ownEdits.length === 0) return
        var includeSubdomains = root.prefs.routeIncludeSubdomains !== false
        var editedIds = _ownEdits.filter(edit => edit.includeSubdomains === includeSubdomains)
            .map(edit => edit.id)
        var settled = Pure.overlapsConfirmedByOwnEdit(overlaps, editedIds)
            .filter(key => !_reopenedDuringOwnEdits.includes(key))
        _ownEdits = []
        _reopenedDuringOwnEdits = []
        if (settled.length > 0) _storeConfirmed(_confirmedKeys().concat(settled))
    }

    function _confirmedKeys() {
        var raw = String((root && root.prefs && root.prefs.routeOverlapsConfirmedSig) || "")
        return raw === "" ? [] : raw.split("|")
    }
    function isConfirmed(overlap) {
        return !!overlap && _confirmedKeys().indexOf(String(overlap.key)) >= 0
    }
    function pending() { return _pending() }
    function _pending() {
        var out = []
        for (var i = 0; i < overlaps.length; i += 1) {
            if (!isConfirmed(overlaps[i])) out.push(overlaps[i])
        }
        return out
    }

    /// Unconfirmed first, then confirmed, each in the detector's order.
    function ordered() {
        var confirmed = []
        for (var i = 0; i < overlaps.length; i += 1) {
            if (isConfirmed(overlaps[i])) confirmed.push(overlaps[i])
        }
        return _pending().concat(confirmed)
    }

    /// Only keys of pairs that still exist are kept, so the stored list
    /// cannot grow past the rules it describes.
    function _storeConfirmed(keys) {
        var live = {}
        for (var i = 0; i < overlaps.length; i += 1) live[String(overlaps[i].key)] = true
        var kept = []
        for (var k = 0; k < keys.length; k += 1) {
            if (live[keys[k]] && kept.indexOf(keys[k]) < 0) kept.push(keys[k])
        }
        _commitConfirmed(kept)
    }

    function _commitConfirmed(keys) {
        if (revokeState === "pending" || revokeState === "unknown") return
        var signature = keys.join("|")
        var limit = Number((root.context || {}).overlapConfirmationMaxBytes || 0)
        confirmationRejected = /[\r\n]/.test(signature) || Pure.utf8Over(signature, limit)
        if (!confirmationRejected)
            root.commitPrefs({ routeOverlapsConfirmedSig: signature })
    }
    function confirm(overlap) {
        if (revokeState === "pending" || revokeState === "unknown") return
        revokeState = "idle"
        revokeOutcomeUncertain = false
        revokeKey = ""
        revokeMessage = ""
        _storeConfirmed(_confirmedKeys().concat([String(overlap.key)]))
    }
    function confirmAll() {
        if (revokeState === "pending" || revokeState === "unknown") return
        revokeState = "idle"
        revokeOutcomeUncertain = false
        revokeKey = ""
        revokeMessage = ""
        var keys = _confirmedKeys()
        for (var i = 0; i < overlaps.length; i += 1) keys.push(String(overlaps[i].key))
        _storeConfirmed(keys)
    }
    function unconfirm(overlap) {
        var key = String(overlap.key)
        if (revokeState === "pending" || (revokeState === "unknown" && key !== revokeKey)) return
        if (revokeState !== "unknown" && _confirmedKeys().indexOf(key) < 0) return
        revokeKey = key
        revokeMessage = root.tr("rules.overlaps.revoke-saving", "Saving…")
        revokeState = "pending"
        var correlationId = root.rpc.rpcOverlapRevokeConfirmation(key)
        if (!correlationId || String(correlationId) === "") {
            _revokeFailed()
            return
        }
        var requestId = String(correlationId)
        root.rpc.registerRpcCallback(requestId, function(ok, payload, errorCode, errorMessage) {
            if (ruleOverlapsController.revokeState !== "pending" || ruleOverlapsController.revokeKey !== key) return
            if (!ok) {
                if (String(errorCode || "") === "rpc-timed-out"
                        || String(errorCode || "") === "transport-disconnected") {
                    ruleOverlapsController._revokeUnknown()
                } else {
                    ruleOverlapsController._revokeFailed()
                }
                return
            }
            var signature = payload && payload["route-overlaps-confirmed-sig"]
            var limit = Number((ruleOverlapsController.root.context || {}).overlapConfirmationMaxBytes || 0)
            if (typeof signature !== "string"
                    || /[\u0000-\u001f\u007f]/.test(signature)
                    || Pure.utf8Over(signature, limit)
                    || signature.split("|").indexOf(key) >= 0) {
                ruleOverlapsController._revokeUnknown()
                return
            }
            ruleOverlapsController.root.installDurableOverlapSignature(signature)
            ruleOverlapsController.revokeState = "idle"
            ruleOverlapsController.revokeMessage = ""
            ruleOverlapsController.revokeOutcomeUncertain = false
            if (ruleOverlapsController._ownEdits.length > 0
                    && !ruleOverlapsController._reopenedDuringOwnEdits.includes(key))
                ruleOverlapsController._reopenedDuringOwnEdits =
                    ruleOverlapsController._reopenedDuringOwnEdits.concat([key])
            ruleOverlapsController._settleOwnEdits()
        })
    }

    function retryRevocation() {
        if ((revokeState !== "failed" && revokeState !== "unknown") || revokeKey === "") return
        unconfirm({ key: revokeKey })
    }

    function _revokeFailed() {
        if (revokeOutcomeUncertain) {
            _revokeUnknown()
            return
        }
        revokeState = "failed"
        revokeMessage = root.tr("rules.overlaps.revoke-failed",
            "Could not save this choice. It is still confirmed; try again.")
        _settleOwnEdits()
    }

    function _revokeUnknown() {
        revokeOutcomeUncertain = true
        revokeState = "unknown"
        revokeMessage = root.tr("rules.overlaps.revoke-unknown",
            "The save result is unknown. Try again to check it.")
    }

    /// Index in `rulesModel`; -1 when absent and -2 when the identity is ambiguous.
    function rowIndexOf(side) {
        if (!side) return -1
        var id = String(side["rule-id"] || "")
        if (id === "") return -1
        var found = -1
        for (var i = 0; i < root.rulesModel.count; i += 1) {
            var row = root.rulesModel.get(i)
            if (Rules.routeBucket(row.targetRoute) === String(side.route) && String(row.id || "") === id) {
                if (found >= 0) return -2
                found = i
            }
        }
        return found
    }
    /// The route as the table names it: a block rule sits in the secondary
    /// bucket but is not a route. `candidate` ({id, route}) is a rule still in
    /// the dialog, not in the table yet.
    function routeOf(side, candidate) {
        var at = rowIndexOf(side)
        if (at === -2) return ""
        if (candidate && String(candidate.id || "") !== ""
                && String(side["rule-id"]) === String(candidate.id)
                && String(side.route) === Rules.routeBucket(candidate.route))
            return String(candidate.route)
        return at >= 0 ? String(root.rulesModel.get(at).targetRoute) : ""
    }

    function describe(side) {
        var type = String(side["rule-type"])
        var value = String(side.value)
        // Both name kinds are a "Domain" rule in the rules list.
        var typeLabel = root.ruleTypeLabel(
            type === "exact-fqdn" || type === "suffix-domain" ? "domain" : type)
        return root.tr("rules.overlaps.rule", "{value} ({type})")
            .replace("{value}", Pure.displayText(type === "suffix-domain" ? "*." + value : value))
            .replace("{type}", typeLabel)
    }
    function actionText(route) {
        return route === "block" ? root.tr("label.block", "Denied")
            : _isPlainRoute(route) ? root.tr("rules.overlaps.via", "via {route}")
                .replace("{route}", root.routeLabel(route)) : ""
    }
    function describeAction(side, route) {
        var rule = describe(side)
        if (route === "block")
            return root.tr("rules.overlaps.deny-rule", "{rule} (deny rule)").replace("{rule}", rule)
        if (_isPlainRoute(route))
            return root.tr("rules.overlaps.rule-on-route", "{rule} on {route}")
                .replace("{route}", root.routeLabel(route)).replace("{rule}", rule)
        return rule
    }
    function mainStaysText() {
        return root.tr("rules.overlaps.main-stays",
            "Addresses of the main connection inside this network stay on the main connection even when the additional connection is down. Leak protection does not block them.")
    }
    function nameScopeText(overlap) {
        var scope = overlap["name-scope"]
        if (!scope) return ""
        var text
        switch (scope.coverage) {
        case "apex-only":
            text = root.tr("rules.overlaps.scope.apex-only", "The overlap covers only {name}.")
            break
        case "descendants-only":
            text = root.tr("rules.overlaps.scope.descendants-only", "The overlap covers only subdomains of {name}.")
            break
        case "apex-and-descendants":
            text = root.tr("rules.overlaps.scope.apex-and-descendants", "The overlap covers {name} and its subdomains.")
            break
        default:
            return ""
        }
        return text.replace("{name}", function() { return Pure.displayText(scope.name) })
    }
    /// One pair as a sentence: the overlaps table reads it to a screen reader,
    /// the rule dialog shows it before the rule is saved.
    function explain(overlap, candidate) {
        var winnerRoute = routeOf(overlap.winner, candidate)
        var loserRoute = routeOf(overlap.loser, candidate)
        var bothRoute = _isPlainRoute(winnerRoute) && _isPlainRoute(loserRoute)
        var kind = String(overlap.kind)
        var winner = describe(overlap.winner)
        var loser = describe(overlap.loser)
        var sentence
        if (overlap["block-wins-tie"] === true && winnerRoute === "block" && _isPlainRoute(loserRoute))
            sentence = root.tr("rules.overlaps.block-tie",
                "{winner} names the same sites as {loser} on {loser-route}. They are denied: on a tie a deny wins over a choice of connection.")
        else if (kind === "duplicate" && bothRoute)
            sentence = root.tr("rules.overlaps.duplicate",
                "{winner} is set on both connections. It goes over {winner-route}: on a tie the main connection wins.")
        else if (kind === "nested" && bothRoute)
            sentence = root.tr("rules.overlaps.nested",
                "{winner} goes over {winner-route}: it is narrower than {loser} on {loser-route}.")
        else {
            winner = kind === "nested" && winnerRoute === "block"
                ? winner : describeAction(overlap.winner, winnerRoute)
            loser = describeAction(overlap.loser, loserRoute)
            sentence = kind === "intersecting"
                ? root.tr("rules.overlaps.intersecting",
                    "{winner} and {loser} share some addresses. Rule priority is evaluated separately for each shared address.")
                : kind === "duplicate"
                ? root.tr("rules.overlaps.duplicate-unknown", "{winner} and {loser} cover the same matches.")
                : winnerRoute === "block"
                ? root.tr("rules.overlaps.nested-block", "{winner} blocks the shared matches because it is narrower than {loser}.")
                : root.tr("rules.overlaps.nested-priority", "{winner} takes priority because it is narrower than {loser}.")
        }
        sentence = sentence
            .replace(/\{(winner|loser|winner-route|loser-route)\}/g, function(token, field) {
                if (field === "winner") return winner
                if (field === "loser") return loser
                return root.routeLabel(field === "winner-route" ? winnerRoute : loserRoute)
            })
        var scope = nameScopeText(overlap)
        if (scope !== "") sentence += " " + scope
        return bothRoute && overlap["main-stays-when-additional-down"] === true
            ? sentence + " " + mainStaysText() : sentence
    }
    /// Offering "send over the other route" only makes sense between two
    /// routing rules (a `?` rule is one); a block on either side is edited in
    /// the rules list.
    function canReroute(overlap) {
        return _isPlainRoute(routeOf(overlap.winner)) && _isPlainRoute(routeOf(overlap.loser))
    }
    function _isPlainRoute(route) { return route === "primary" || route === "secondary" }

    /// Send the shared hosts over the loser's route. A nested winner moves to
    /// that route; of a duplicate the winning copy is switched off, which is
    /// what the review dialog does for the same pair.
    function sendOverLoserRoute(overlap) {
        if (root.ruleEditsLocked === true || !canSendOverCurrentPairs
                || overlaps.indexOf(overlap) < 0 || !canReroute(overlap)) return
        if (!_validateSendOver()) {
            invalidateSendOver()
            root.refreshRulesOverlaps()
            return
        }
        var at = rowIndexOf(overlap.winner)
        if (at < 0) return
        if (String(overlap.kind) === "duplicate")
            root.rulesModel.setProperty(at, "enabled", false)
        else {
            root.rulesModel.setProperty(at, "targetRoute", String(overlap.loser.route))
            // The tray hosts this controller too and keeps no verdicts.
            if (typeof root.rejudgeRowRoute === "function") root.rejudgeRowRoute(at)
        }
        root.rulesModelEdited()
        root._recomputeRulesDirty()
        root.statusLine = root.tr("rules.preview-notice",
            "Rule changes take effect only after you review and apply them.")
        root.refreshRulesOverlaps()
    }

    function open() {
        root.requestSectionChange("rule-overlaps")
        root.refreshRulesOverlaps()
    }
}
