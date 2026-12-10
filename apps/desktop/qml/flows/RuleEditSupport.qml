import QtQuick 2.15
import "../components"
import "../lib/rules.js" as Rules

// The bridge-facing half of the add/edit rule form: type labels, what a saved
// form becomes, the overlap preview and the comment sidecar. The main window
// and the tray's add-rule window both host `RuleEditDialog`, and each holds one
// of these, so the two forms cannot drift apart. Pure parts live in
// `lib/rules.js`.
QtObject {
    id: support

    /// The window hosting the dialog; supplies `tr(key, fallback)`.
    property var host: null
    /// The host's language: a change drops the cached type labels.
    property string language: ""
    /// RpcTransport instance.
    property var rpc: null
    /// ACE codec; a host that already has one passes it in.
    property var aceCodec: HostAceCodec {}

    /// The rules could not be serialized; the host says so where it reports.
    signal serializeFailed()

    // `ruleTypeLabel` runs once per row on every rules-table sort pass.
    property var _labelCache: ({})
    onLanguageChanged: _labelCache = ({})

    readonly property bool _bridgeReady: typeof nrrNativeBridge !== "undefined"
        && nrrNativeBridge !== null

    // Both saves and checkpoints leave the window in issue order. The
    // launcher's worker mutex only orders requests after their workers start.
    property var _commentRequests: []

    function _queueCommentRequest(operation, send, answered) {
        var start = function() {
            var finish = function(ok, payload, code, message) {
                try {
                    if (!ok) console.log(operation + " failed:", code, message)
                    answered(ok ? payload : null)
                } finally {
                    _commentRequests.shift()
                    if (_commentRequests.length !== 0) _commentRequests[0]()
                }
            }
            var corr = send()
            if (corr) rpc.registerRpcCallback(corr, finish)
            else finish(false, null, "", "")
        }
        _commentRequests.push(start)
        if (_commentRequests.length === 1) start()
    }

    function beginCommentEdit(includeComments, done) {
        if (!_bridgeReady || !rpc || typeof nrrNativeBridge.rpcSidecarCommentCheckpoint !== "function") {
            done(null)
            return
        }
        _queueCommentRequest("sidecar.comment.checkpoint", function() {
            return nrrNativeBridge.rpcSidecarCommentCheckpoint(includeComments)
        }, done)
    }

    function commitCommentEdit(checkpoint, rows, done) {
        if (rows.length === 0) {
            done({ changed: 0, conflicts: 0 })
            return
        }
        if (!checkpoint || !_bridgeReady || !rpc
                || typeof nrrNativeBridge.rpcSidecarCommentCommit !== "function") {
            done(null)
            return
        }
        var entries = []
        for (var i = 0; i < rows.length; i += 1) {
            var row = rows[i]
            var parts = Rules.sidecarRuleSignatureParts(row)
            if (parts.type === "" || parts.value === "" || parts.route === "") continue
            parts.comment = String(row.comment || "")
            if (row.commentSource) parts.source = Rules.sidecarRuleSignatureParts(row.commentSource)
            entries.push(parts)
        }
        _queueCommentRequest("sidecar.comment.commit", function() {
            return nrrNativeBridge.rpcSidecarCommentCommit(checkpoint, entries)
        }, done)
    }

    function commentEditMessage(result) {
        if (!result)
            return host.tr("status.sidecar-comments-save-failed", "Could not save rule comments.")
        if (result.conflicts > 0)
            return host.tr("status.sidecar-comments-conflict",
                "Some rule comments were skipped because the comment store changed.")
        return ""
    }

    function ruleTypeLabel(id) {
        var slug = String(id)
        var cached = _labelCache[slug]
        if (cached !== undefined) return cached
        var label = host.tr("rules.type." + slug, slug)
        _labelCache[slug] = label
        return label
    }

    /// The type as a picker offers it: its name with a plain explanation.
    function ruleTypeChoiceLabel(id) {
        var slug = String(id)
        return host.tr("rules.type-explained." + slug, ruleTypeLabel(slug))
    }

    /// Lowercase ACE form kept beside a row's value, so the table search
    /// matches either spelling without a bridge call per keystroke.
    function aceLowerForSearch(value) {
        return aceCodec.encode(value).toLowerCase()
    }

    function serviceRowToModelRow(w) {
        return Rules.serviceRuleRowToModelRow(w, ruleTypeLabel, aceCodec.decode,
            aceLowerForSearch)
    }

    /// The table row for form fields `f` (see `Rules.ruleRowFromForm`).
    function ruleRowFromForm(f, id) {
        return Rules.ruleRowFromForm(f, id, {
            ruleTypeLabel: ruleTypeLabel,
            punycodeHint: aceCodec.hint,
            aceLowerForSearch: aceLowerForSearch
        })
    }

    /// The table row a saved `dialog` (a `RuleEditDialog`) stands for.
    function ruleRowFromDialog(dialog, id) {
        return ruleRowFromForm({
            ruleType: dialog.localRuleType,
            value: dialog.localValue,
            route: dialog.localRoute,
            verify: dialog.localVerify,
            comment: dialog.localComment,
            enabled: dialog.localEnabled
        }, id)
    }

    /// Route overlaps the rule still in the dialog would take part in, against
    /// `rows` with that rule in place of row `index` (appended when negative).
    /// `done(pairs, candidate)` is not called when the bridge is out.
    function candidateRouteOverlaps(rows, index, row, includeSubdomains, done) {
        if (!_bridgeReady || !rpc || typeof nrrNativeBridge.rpcRulesOverlaps !== "function") return
        var rulesJson = ""
        try {
            rulesJson = Rules.buildRulesJson(Rules.rowsWithCandidate(rows, index, row),
                aceCodec.encode)
        } catch (err) {
            // A value the wire refuses has no overlaps to show; the dialog's
            // verdict already says why.
            if (Rules.wireRefusalCode(err) !== "") return
            console.error("rule overlap preview: rules serialization failed:", err)
            serializeFailed()
            return
        }
        if (!rulesJson) return
        var candidate = { id: String(row.id), route: String(row.targetRoute) }
        var corr = nrrNativeBridge.rpcRulesOverlaps(rulesJson, includeSubdomains)
        rpc.registerRpcCallback(corr, function(ok, payload) {
            done(Rules.overlapsOfRule((ok && payload && payload["route-overlaps"]) || [],
                candidate.id), candidate)
        })
    }

    /// Write one row's comment into the sidecar; an empty one deletes it.
    /// `answered`, when given, receives the reply or null on failure.
    function writeComment(row, answered) {
        var done = (typeof answered === "function") ? answered : function() {}
        if (!_bridgeReady || !rpc
                || typeof nrrNativeBridge.rpcSidecarCommentWrite !== "function") {
            done(null)
            return
        }
        var p = Rules.sidecarRuleSignatureParts(row)
        if (p.type === "" || p.value === "" || p.route === "") {
            done(null)
            return
        }
        var comment = String((row && row.comment) || "")
        _queueCommentRequest("sidecar.comment.write", function() {
            return nrrNativeBridge.rpcSidecarCommentWrite(p.type, p.value, p.route, comment)
        }, done)
    }
}
