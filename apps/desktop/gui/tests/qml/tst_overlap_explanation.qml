import QtQuick 2.15
import QtTest 1.3
import "../../../qml/flows" as Flows
import "../../../qml/sections" as Sections
import "../../../qml/theme" as Theme
import "../../../qml/lib/rules.js" as Rules

Item {
    width: 1100
    height: 600
    readonly property var splitPair: ({
        key: "equal-split",
        kind: "intersecting",
        winner: { "rule-id": "p", "rule-type": "ip-range", value: "10.0.0.1–10.0.0.4", route: "primary" },
        loser: { "rule-id": "s", "rule-type": "ip-range", value: "10.0.0.3–10.0.0.6", route: "secondary" }
    })

    QtObject {
        id: stub
        property int uiRevision: 0
        property var rulesModel: ({
            rows: [{ id: "p", targetRoute: "primary" }, { id: "s", targetRoute: "secondary" }],
            get count() { return this.rows.length },
            get: function(index) { return this.rows[index] }
        })
        property var routingState: ({ ruleConflicts: [] })
        property var prefs: ({})
        property var ruleOverlapsController: controller
        property var uiTheme: theme
        property color textColor: theme.colorText
        property color mutedTextColor: theme.colorTextMuted
        property bool ruleEditsLocked: false
        readonly property var context: ({ overlapConfirmationMaxBytes: 16384 })
        property var rpc: revokeRpc
        function tr(key, fallback) { return fallback }
        function ruleTypeLabel(type) { return type }
        function routeLabel(route) {
            return route === "block" ? "Denied" : route === "primary" ? "Main" : "Additional"
        }
        function routeChoiceLabel(route) { return routeLabel(route) }
        function refreshRulesOverlaps() {}
        function rulesModelEdited() {}
        function _recomputeRulesDirty() {}
        function commitPrefs(changes) { prefs = Object.assign({}, prefs, changes) }
        function installDurableOverlapSignature(signature) {
            commitPrefs({ routeOverlapsConfirmedSig: signature })
        }
        property string statusLine
    }

    QtObject {
        id: revokeRpc
        property string requestedKey: ""
        function rpcOverlapRevokeConfirmation(key) {
            requestedKey = key
            return "revoke"
        }
        function registerRpcCallback(request, callback) {
            const remaining = String(stub.prefs.routeOverlapsConfirmedSig || "")
                .split("|").filter(key => key !== requestedKey).join("|")
            callback(true, { "route-overlaps-confirmed-sig": remaining }, "", "")
        }
    }

    Theme.ThemeTokens { id: theme }

    Flows.RuleOverlapsController {
        id: controller
        root: stub
        overlaps: [splitPair]
    }

    Sections.RuleOverlapsSection {
        id: section
        anchors.fill: parent
        root: stub
    }

    TestCase {
        name: "OverlapExplanation"
        when: windowShown

        function hasVisibleText(item, text) {
            if (item.visible && item.text === text) return true
            const children = item.children || []
            return children.some(child => hasVisibleText(child, text))
        }

        function test_intersecting_ranges_describe_each_address_without_claiming_a_majority() {
            // The shared addresses .3 and .4 go to different routes.
            var explanation = controller.explain(splitPair)
            verify(explanation.includes("10.0.0.1–10.0.0.4 (ip-range) on Main"), explanation)
            verify(explanation.includes("10.0.0.3–10.0.0.6 (ip-range) on Additional"), explanation)
            verify(explanation.includes("Rule priority is evaluated separately for each shared address."), explanation)
            verify(!explanation.includes("most of them"), explanation)
        }

        function test_intersecting_pair_uses_neutral_headers_and_reason() {
            tryVerify(() => hasVisibleText(section, "10.0.0.1–10.0.0.4 (ip-range)"))
            verify(hasVisibleText(section, "Rule"))
            verify(hasVisibleText(section, "Other rule"))
            verify(hasVisibleText(section, "Reason"))
            verify(hasVisibleText(section, "Priority by address"))
        }

        function test_nested_candidate_deny_is_described_as_a_rule_action() {
            const narrow = { "rule-id": "draft", "rule-type": "exact-fqdn", value: "news.example.com", route: "secondary" }
            const wide = { "rule-id": "saved", "rule-type": "suffix-domain", value: "example.com", route: "primary" }
            const nested = { kind: "nested", winner: narrow, loser: wide }
            const denied = controller.explain(nested, { id: "draft", route: "block" })
            verify(denied.includes("blocks"), denied)
            verify(denied.includes("news.example.com"), denied)
            verify(denied.includes("*.example.com"), denied)
            verify(!denied.includes("Denied"), denied)

            const routedPair = {
                kind: "nested",
                winner: splitPair.winner,
                loser: { "rule-id": "saved", "rule-type": "suffix-domain", value: "example.com", route: "secondary" }
            }
            const routed = controller.explain(routedPair, { id: "saved", route: "block" })
            verify(routed.includes("deny rule"), routed)
            verify(routed.includes("Main"), routed)
            verify(!routed.includes("Denied"), routed)
        }

        function test_intersecting_candidate_deny_keeps_both_rules_and_address_priority() {
            const reverse = { kind: "intersecting", winner: splitPair.loser, loser: splitPair.winner }
            for (const pair of [splitPair, reverse]) {
                const explanation = controller.explain(pair, { id: "s", route: "block" })
                verify(explanation.includes("deny rule"), explanation)
                verify(explanation.includes(splitPair.winner.value), explanation)
                verify(explanation.includes(splitPair.loser.value), explanation)
                verify(explanation.includes("Rule priority is evaluated separately for each shared address."), explanation)
                verify(!explanation.includes("Denied"), explanation)
            }
        }

        function test_unknown_side_is_neutral_and_cannot_be_rerouted() {
            const pending = {
                kind: "nested",
                winner: { "rule-id": "p", "rule-type": "exact-fqdn", value: "news.example.com", route: "primary" },
                loser: { "rule-id": "gone", "rule-type": "suffix-domain", value: "example.com", route: "secondary" }
            }
            const explanation = controller.explain(pending, { id: "gone", route: "primary" })
            verify(explanation.includes("news.example.com"), explanation)
            verify(explanation.includes("*.example.com"), explanation)
            verify(!explanation.includes("Additional") && !explanation.includes("Denied"), explanation)
            verify(!controller.canReroute(pending))
        }

        function test_duplicate_id_in_one_bucket_does_not_pick_an_action() {
            const model = stub.rulesModel
            stub.rulesModel = ({
                rows: [...model.rows, { id: "s", targetRoute: "block" }],
                get count() { return this.rows.length },
                get: model.get
            })
            try {
                const explanation = controller.explain(splitPair)
                verify(!explanation.includes("Additional") && !explanation.includes("Denied"), explanation)
                verify(!controller.canReroute(splitPair))
                const draft = controller.explain(splitPair, { id: "s", route: "block" })
                verify(!draft.includes("deny rule") && !draft.includes("Additional"), draft)
            } finally {
                stub.rulesModel = model
            }
        }

        function test_deny_row_shows_the_action_without_a_connection_prefix() {
            const model = stub.rulesModel
            const pairs = controller.overlaps
            stub.rulesModel = ({
                rows: [{ id: "p", targetRoute: "primary" }, { id: "s", targetRoute: "block" }],
                get count() { return this.rows.length },
                get: model.get
            })
            try {
                const rerouted = controller.explain(splitPair, { id: "s", route: "secondary" })
                verify(rerouted.includes("on Additional"), rerouted)
                verify(!rerouted.includes("deny rule"), rerouted)
                for (const pair of [splitPair, {
                    key: "reverse-split", kind: "intersecting",
                    winner: splitPair.loser, loser: splitPair.winner
                }]) {
                    controller.overlaps = [pair]
                    tryVerify(() => hasVisibleText(section, "Denied"))
                    verify(!hasVisibleText(section, "via Denied"))
                    verify(!hasVisibleText(section, "Send over Main"))
                    verify(!hasVisibleText(section, "Send over Additional"))
                }
            } finally {
                controller.overlaps = pairs
                stub.rulesModel = model
            }
        }

        function test_delayed_overlap_reply_cannot_move_a_replacement_with_the_same_id() {
            const model = stub.rulesModel
            const pairs = controller.overlaps
            stub.rulesModel = ({
                rows: [
                    { id: "p", targetRoute: "primary", ruleType: "ip-range", matchValue: "10.0.0.1–10.0.0.4", enabled: true },
                    { id: "s", targetRoute: "secondary", ruleType: "ip-range", matchValue: "10.0.0.3–10.0.0.6", enabled: true }
                ],
                get count() { return this.rows.length },
                get: model.get,
                setProperty: function(index, name, value) { this.rows[index][name] = value }
            })
            try {
                const originalBook = Rules.buildRulesJson(stub.rulesModel.rows)
                const original = () => originalBook === Rules.buildRulesJson(stub.rulesModel.rows)
                controller.update([splitPair], true, true, original)
                verify(controller.canSendOverCurrentPairs)
                const originalRow = stub.rulesModel.rows[0]
                stub.rulesModel.rows[0] = {
                    id: "p", targetRoute: "primary", ruleType: "exact-fqdn", matchValue: "replacement.example", enabled: true
                }
                controller.sendOverLoserRoute(splitPair)
                compare(stub.rulesModel.rows[0].targetRoute, "primary")
                verify(!controller.canSendOverCurrentPairs)
                controller.update([splitPair], false, true, original)
                controller.sendOverLoserRoute(splitPair)
                compare(stub.rulesModel.rows[0].targetRoute, "primary")
                verify(!controller.canSendOverCurrentPairs)
                verify(hasVisibleText(section, "Sending over another connection is available once the overlap check is up to date."))

                const replacementBook = Rules.buildRulesJson(stub.rulesModel.rows)
                const current = () => replacementBook === Rules.buildRulesJson(stub.rulesModel.rows)
                controller.update([], true, true, current)
                controller.sendOverLoserRoute(splitPair)
                compare(stub.rulesModel.rows[0].targetRoute, "primary")

                stub.rulesModel.rows[0] = originalRow
                controller.update([splitPair], true, true, original)
                controller.sendOverLoserRoute(controller.overlaps[0])
                compare(stub.rulesModel.rows[0].targetRoute, "secondary")
            } finally {
                controller.invalidateSendOver()
                controller.overlaps = pairs
                stub.rulesModel = model
            }
        }

        function test_reload_does_not_inherit_confirmation_for_a_different_action() {
            const prefs = stub.prefs
            const pairs = controller.overlaps
            const routed = {
                key: "secondary:route:exact-fqdn:video.example.com>primary:route:suffix-domain:example.com",
                kind: "nested",
                winner: { "rule-id": "s", "rule-type": "exact-fqdn", value: "video.example.com", route: "secondary" },
                loser: { "rule-id": "p", "rule-type": "suffix-domain", value: "example.com", route: "primary" }
            }
            try {
                stub.prefs = { routeOverlapsConfirmedSig: routed.key }
                controller.update([routed], true, true, () => true)
                verify(controller.isConfirmed(routed))
                compare(controller.pendingCount, 0)
                for (const action of ["block", "verify-primary"]) {
                    const changed = Object.assign({}, routed, {
                        key: routed.key.replace("secondary:route:", "secondary:" + action + ":")
                    })
                    controller.update([changed], true, true, () => true)
                    verify(!controller.isConfirmed(changed))
                    compare(controller.pendingCount, 1)
                }
                stub.prefs = {
                    routeOverlapsConfirmedSig: "secondary:exact-fqdn:video.example.com>primary:suffix-domain:example.com"
                }
                controller.update([routed], true, true, () => true)
                compare(controller.pendingCount, 1)
                controller.confirm(routed)
                compare(stub.prefs.routeOverlapsConfirmedSig, routed.key)
                compare(controller.pendingCount, 0)
            } finally {
                controller.invalidateSendOver()
                controller.overlaps = pairs
                stub.prefs = prefs
            }
        }

        function test_changed_name_scope_is_visible_on_a_pending_overlap() {
            const prefs = stub.prefs
            const pairs = controller.overlaps
            const apex = "api.example.com"
            const identity = "secondary:route:exact-fqdn:api.example.com>primary:route:suffix-domain:example.com"
            const pair = {
                kind: "nested",
                winner: { "rule-id": "s", "rule-type": "exact-fqdn", value: apex, route: "secondary" },
                loser: { "rule-id": "p", "rule-type": "suffix-domain", value: "example.com", route: "primary" }
            }
            try {
                stub.prefs = { routeOverlapsConfirmedSig: "a:" + identity }
                for (const [coverage, prefix, expected] of [
                    ["apex-only", "a:", "The overlap covers only api.example.com."],
                    ["descendants-only", "d:", "The overlap covers only subdomains of api.example.com."],
                    ["apex-and-descendants", "b:", "The overlap covers api.example.com and its subdomains."]
                ]) {
                    const match = Object.assign({}, pair, {
                        key: prefix + identity,
                        "name-scope": { name: apex, coverage: coverage }
                    })
                    controller.update([match], true, true, () => true)
                    compare(controller.pendingCount, coverage === "apex-only" ? 0 : 1)
                    verify(controller.explain(match).includes(expected))
                    if (coverage === "apex-only") {
                        stub.prefs = { routeOverlapsConfirmedSig: identity }
                        compare(controller.pendingCount, 1)
                        stub.prefs = { routeOverlapsConfirmedSig: "apex-only:" + identity }
                        compare(controller.pendingCount, 1)
                        stub.prefs = { routeOverlapsConfirmedSig: "a:" + identity }
                    }
                    if (coverage !== "apex-only")
                        tryVerify(() => hasVisibleText(section, expected))
                }
                compare(controller.nameScopeText(pair), "")
            } finally {
                controller.invalidateSendOver()
                controller.overlaps = pairs
                stub.prefs = prefs
            }
        }

        function test_delayed_own_edit_does_not_confirm_a_pair_after_scope_setting_changes() {
            const prefs = stub.prefs
            const pairs = controller.overlaps
            const pair = {
                key: "b:scope-key",
                kind: "nested",
                winner: { "rule-id": "s", "rule-type": "exact-fqdn", value: "api.example.com", route: "secondary" },
                loser: { "rule-id": "p", "rule-type": "suffix-domain", value: "example.com", route: "primary" },
                "name-scope": { name: "api.example.com", coverage: "apex-and-descendants" }
            }
            try {
                stub.prefs = { routeIncludeSubdomains: false }
                controller.noteOwnEdit("s")
                stub.prefs = { routeIncludeSubdomains: true }
                controller.update([pair], false, true, () => false)
                controller.update([pair], true, true, () => true)
                compare(controller.pendingCount, 1)
                controller.noteOwnEdit("s")
                controller.update([pair], true, true, () => true)
                compare(controller.pendingCount, 0)
            } finally {
                controller._ownEdits = []
                controller.invalidateSendOver()
                controller.overlaps = pairs
                stub.prefs = prefs
            }
        }

        function limitPair(key, id) {
            return { key: key, kind: "nested",
                     winner: { "rule-id": id }, loser: { "rule-id": "p" } }
        }

        function test_confirmation_limit_counts_utf8_after_deduplication() {
            const prefs = stub.prefs
            const pairs = controller.overlaps
            const atLimit = limitPair("a".repeat(16382) + "é", "at")
            try {
                stub.prefs = {}
                controller.update([atLimit, atLimit], true, true, () => true)
                controller.confirmAll()
                compare(stub.prefs.routeOverlapsConfirmedSig, atLimit.key)
                controller.unconfirm(atLimit)
                compare(stub.prefs.routeOverlapsConfirmedSig, "")
                for (const key of ["b".repeat(16383) + "é", "line\nbreak", "line\rbreak"]) {
                    const rejected = limitPair(key, "reject")
                    controller.update([rejected], true, true, () => true)
                    controller.confirm(rejected)
                    compare(stub.prefs.routeOverlapsConfirmedSig, "")
                    verify(!controller.isConfirmed(rejected))
                }
            } finally {
                controller.confirmationRejected = false
                controller.overlaps = pairs
                stub.prefs = prefs
            }
        }

        function test_rejected_batch_and_own_edit_leave_only_the_accepted_confirmation() {
            const prefs = stub.prefs
            const pairs = controller.overlaps
            const first = limitPair("first", "first")
            const next = limitPair("b".repeat(16377) + "é", "next")
            try {
                stub.prefs = { routeOverlapsConfirmedSig: "first" }
                controller.update([first, next], true, true, () => true)
                controller.confirmAll()
                compare(stub.prefs.routeOverlapsConfirmedSig, "first")
                verify(!controller.isConfirmed(next))
                tryVerify(() => hasVisibleText(section,
                    "Could not confirm these overlaps. The confirmation limit was reached."))
                controller.noteOwnEdit("next")
                controller.update([first, next], true, true, () => true)
                compare(stub.prefs.routeOverlapsConfirmedSig, "first")
                verify(!controller.isConfirmed(next))
                controller.unconfirm(first)
                compare(stub.prefs.routeOverlapsConfirmedSig, "")
                stub.prefs = { routeOverlapsConfirmedSig: "first|unrelated" }
                controller.unconfirm(first)
                compare(stub.prefs.routeOverlapsConfirmedSig, "unrelated")
            } finally {
                controller._ownEdits = []
                controller.confirmationRejected = false
                controller.overlaps = pairs
                stub.prefs = prefs
            }
        }
    }
}
