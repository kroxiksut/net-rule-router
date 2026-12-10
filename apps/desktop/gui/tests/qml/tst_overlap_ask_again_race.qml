import QtQuick
import QtTest
import "../../../qml/flows" as Flows

TestCase {
    name: "OverlapAskAgainRace"

    QtObject {
        id: rpcStub
        property int nextId: 0
        property var callbacks: ({})
        property var sentKeys: []
        function rpcOverlapRevokeConfirmation(key) {
            nextId += 1
            sentKeys = sentKeys.concat([String(key)])
            return "revoke-" + nextId
        }
        function registerRpcCallback(id, callback) {
            var next = Object.assign({}, callbacks)
            next[String(id)] = callback
            callbacks = next
        }
        function answer(id, ok, payload, code) {
            var next = Object.assign({}, callbacks)
            var callback = next[String(id)]
            delete next[String(id)]
            callbacks = next
            if (callback) callback(ok, payload, code || "", "")
        }
    }

    QtObject {
        id: stub
        property int uiRevision: 0
        property var context: ({ overlapConfirmationMaxBytes: 16384 })
        property var routingState: ({ ruleConflicts: [] })
        property var prefs: ({ routeIncludeSubdomains: true, routeOverlapsConfirmedSig: "" })
        property var rpc: rpcStub
        property int commits: 0
        function commitPrefs(patch) {
            commits += 1
            prefs = Object.assign({}, prefs, patch)
        }
        function installDurableOverlapSignature(signature) {
            prefs = Object.assign({}, prefs, { routeOverlapsConfirmedSig: String(signature || "") })
        }
        // Mirrors Main.qml's snapshot rule so timeout cases prove the controller
        // keeps the signature suppressed until the correlated retry resolves.
        function genericSnapshot() {
            var snapshot = Object.assign({}, prefs)
            if (controller.suppressSignatureSnapshots) delete snapshot.routeOverlapsConfirmedSig
            return snapshot
        }
        function tr(key, fallback) { return fallback }
    }

    Flows.RuleOverlapsController { id: controller; root: stub }

    function pair(name, ruleId) {
        return {
            key: "b:secondary:route:exact-fqdn:api.sub.example.com>primary:route:suffix-domain:" + name,
            kind: "nested",
            winner: { "rule-id": "api" },
            loser: { "rule-id": ruleId || name }
        }
    }

    function prepare() {
        rpcStub.nextId = 0
        rpcStub.callbacks = ({})
        rpcStub.sentKeys = []
        stub.commits = 0
        controller.revokeState = "idle"
        controller.revokeOutcomeUncertain = false
        controller.revokeKey = ""
        controller.revokeMessage = ""
        controller.confirmationRejected = false
        controller._ownEdits = []
        controller._reopenedDuringOwnEdits = []
        controller._ownEditsReadyToSettle = false
        var a = pair("example.com", "wide")
        var b = pair("sub.example.com", "narrow")
        stub.prefs = { routeIncludeSubdomains: true,
                       routeOverlapsConfirmedSig: a.key + "|" + b.key }
        controller.update([a, b], true, true, function() { return true })
        return { a: a, b: b, original: a.key + "|" + b.key }
    }

    function test_success_waits_for_durable_ack_and_settles_only_sibling() {
        var p = prepare()
        controller.noteOwnEdit("api")
        controller.unconfirm(p.a)
        compare(controller.revokeState, "pending")
        verify(controller.isConfirmed(p.a), "the old accepted signature stays visible until ACK")
        compare(stub.prefs.routeOverlapsConfirmedSig, p.original)
        verify(controller.suppressSignatureSnapshots)

        controller.update([p.a, p.b], true, true, function() { return true })
        verify(controller._ownEdits.length > 0, "an in-flight revoke holds own-edit settlement")
        controller.confirmationRejected = true
        rpcStub.answer("revoke-1", true, { "route-overlaps-confirmed-sig": p.b.key })

        compare(controller.revokeState, "idle")
        verify(!controller.isConfirmed(p.a), "the acknowledged exact key is removed")
        verify(controller.isConfirmed(p.b), "the sibling may still settle from the own edit")
        compare(stub.prefs.routeOverlapsConfirmedSig, p.b.key)
        compare(controller.pending().map(overlap => overlap.key), [p.a.key])
        verify(!controller.suppressSignatureSnapshots)
    }

    function test_explicit_store_failure_restores_confirmed_state_and_is_retryable() {
        var p = prepare()
        controller.unconfirm(p.a)
        rpcStub.answer("revoke-1", false, null, "preferences-write-failed")

        compare(controller.revokeState, "failed")
        verify(controller.isConfirmed(p.a))
        compare(stub.prefs.routeOverlapsConfirmedSig, p.original)
        verify(!controller.suppressSignatureSnapshots)
        verify(controller.revokeMessage.indexOf("try again") >= 0)
        compare(stub.genericSnapshot().routeOverlapsConfirmedSig, p.original)

        controller.unconfirm(p.a)
        compare(controller.revokeState, "pending")
        rpcStub.answer("revoke-2", true, { "route-overlaps-confirmed-sig": p.b.key })
        compare(stub.prefs.routeOverlapsConfirmedSig, p.b.key)
        verify(!controller.isConfirmed(p.a))
    }

    function test_confirm_all_clears_a_previous_retry_offer() {
        var p = prepare()
        controller.unconfirm(p.a)
        rpcStub.answer("revoke-1", false, null, "preferences-write-failed")
        compare(controller.revokeState, "failed")
        controller.confirmAll()
        compare(controller.revokeState, "idle")
        compare(controller.revokeKey, "")
        compare(controller.revokeMessage, "")
        compare(stub.prefs.routeOverlapsConfirmedSig, p.original)
    }

    function test_timeout_keeps_signature_out_of_snapshots_until_idempotent_retry() {
        var p = prepare()
        controller.unconfirm(p.a)
        rpcStub.answer("revoke-1", false, null, "rpc-timed-out")

        compare(controller.revokeState, "unknown")
        verify(controller.isConfirmed(p.a), "a timeout is not treated as a saved revoke")
        verify(controller.suppressSignatureSnapshots)
        verify(stub.genericSnapshot().routeOverlapsConfirmedSig === undefined,
               "a stale full snapshot must not re-enable the old key")
        controller.update([], true, true, function() { return true })

        // A late answer from the expired correlation is ignored; the controller
        // stays uncertain until a new request receives its own matching ACK.
        rpcStub.answer("revoke-1", true, { "route-overlaps-confirmed-sig": p.b.key })
        compare(controller.revokeState, "unknown")
        verify(stub.genericSnapshot().routeOverlapsConfirmedSig === undefined)

        controller.retryRevocation()
        compare(rpcStub.sentKeys.length, 2)
        rpcStub.answer("revoke-2", false, null, "preferences-write-failed")
        compare(controller.revokeState, "unknown",
                "an I/O failure on retry cannot resolve the earlier timed-out attempt")
        verify(controller.suppressSignatureSnapshots)
        verify(stub.genericSnapshot().routeOverlapsConfirmedSig === undefined)

        controller.retryRevocation()
        compare(rpcStub.sentKeys.length, 3)
        rpcStub.answer("revoke-3", true, { "route-overlaps-confirmed-sig": p.b.key })
        compare(controller.revokeState, "idle")
        compare(stub.prefs.routeOverlapsConfirmedSig, p.b.key)
        verify(!controller.suppressSignatureSnapshots)
    }

    function test_only_one_revoke_is_in_flight_and_ack_must_match_exact_result() {
        var p = prepare()
        controller.unconfirm(p.a)
        controller.unconfirm(p.b)
        compare(rpcStub.sentKeys.length, 1, "a second key cannot race the first ACK")
        rpcStub.answer("revoke-1", true, {
            "route-overlaps-confirmed-sig": p.a.key + "|" + p.b.key
        })
        compare(controller.revokeState, "unknown", "a stale/malformed result is not installed")
        verify(controller.suppressSignatureSnapshots)
        verify(controller.isConfirmed(p.a))
    }

    function test_durable_ack_is_authoritative_when_other_preferences_changed() {
        var p = prepare()
        controller.unconfirm(p.a)
        var authoritative = "secondary:exact-fqdn:later.example"
        rpcStub.answer("revoke-1", true, {
            "route-overlaps-confirmed-sig": authoritative
        })
        compare(controller.revokeState, "idle")
        compare(stub.prefs.routeOverlapsConfirmedSig, authoritative)
        verify(!controller.isConfirmed(p.a))

        var next = prepare()
        controller.unconfirm(next.a)
        rpcStub.answer("revoke-1", true, {
            "route-overlaps-confirmed-sig": next.a.key + "|secondary:exact-fqdn:later.example"
        })
        compare(controller.revokeState, "unknown",
                "an ACK that still contains the exact revoked key is not installed")
        verify(controller.suppressSignatureSnapshots)
        verify(controller.isConfirmed(next.a))
    }
}
