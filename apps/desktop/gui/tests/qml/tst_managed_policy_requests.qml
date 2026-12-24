import QtQuick
import QtTest
import "../../../qml/components" as Components
import "../../../qml/theme" as Theme

Item {
    id: canvas
    width: 900
    height: 700
    property var uiTheme: tokens
    property color textColor: tokens.colorText
    property color mutedTextColor: tokens.colorTextMuted
    property var rpc: mockRpc
    property bool online: true
    property var managedPolicyStatus: null
    property bool managedPolicyStatusAvailable: true
    property int policyReadSerial: 0
    property string statusLine: ""
    function _routingBackendConnected() { return online }
    function tr(key, fallback) { return fallback }
    function routeLabel(route) { return route === "primary" ? "Main" : "Additional" }
    function ipcErrorLabel(code) { return code }
    function reserveManagedPolicyStatusRead() { return ++policyReadSerial }
    function adoptManagedPolicyStatus(policy, serial) {
        if (serial !== policyReadSerial) return false
        managedPolicyStatus = policy
        managedPolicyStatusAvailable = true
        return true
    }
    Theme.ThemeTokens { id: tokens }
    QtObject {
        id: mockRpc
        property var callbacks: ({})
        property int serial: 0
        property string lastList: ""
        property var submits: []
        property var rejects: []
        function rpcManagedPolicyRequestsList() { lastList = "list-" + (++serial); return lastList }
        function rpcManagedPolicyRequestsSubmit(payload) { submits.push(payload); return "submit-" + (++serial) }
        function rpcManagedPolicyRequestsReject(payload) { rejects.push(payload); return "reject-" + (++serial) }
        function registerRpcCallback(id, callback) { callbacks[id] = callback }
    }
    Component { id: panelComponent; Components.ManagedPolicyRequestsPanel { root: canvas } }
    TestCase {
        name: "ManagedPolicyRequests"
        when: windowShown
        readonly property string revision: "9007199254740993"
        readonly property string requestId: "9007199254740995"

        function policy(owner) {
            return {"enabled": true, "revision": revision, "selected-owner": "unix:uid:1000",
                "caller-is-owner": owner, "configuration-supported": false, "enforcement-confirmed": false}
        }
        function record(status) {
            return {"id": requestId, "requester": "unix:uid:1001", "owner": "unix:uid:1000",
                "owner-revision": revision, "address-kind": "host", "address": "site.example",
                "desired-route": "secondary", "reason": "manual-access-needed", "evidence": null,
                "status": status}
        }
        function fresh(owner) {
            canvas.managedPolicyStatus = policy(owner)
            canvas.statusLine = ""
            mockRpc.submits = []
            mockRpc.rejects = []
            mockRpc.lastList = ""
            var panel = createTemporaryObject(panelComponent, canvas)
            verify(panel !== null)
            verify(mockRpc.lastList !== "")
            mockRpc.callbacks[mockRpc.lastList](true, {"policy": policy(owner), "own-requests": [],
                "owner-inbox": owner ? [record("pending")] : null})
            return panel
        }
        function test_submit_exact_revision_and_no_decision_for_requester() {
            var panel = fresh(false)
            panel.expanded = true
            panel.rejectRequest(record("pending"))
            compare(mockRpc.rejects.length, 0)
            findChild(panel, "managedRequestAddress").text = "site.example"
            findChild(panel, "managedRequestRoute").currentIndex = 1
            findChild(panel, "managedRequestReason").currentIndex = 1
            panel.submitRequest()
            compare(mockRpc.submits.length, 1)
            compare(mockRpc.submits[0]["expected-revision"], revision)
            compare(mockRpc.submits[0]["desired-route"], "secondary")
            compare(mockRpc.submits[0].reason, "manual-work-study")
        }
        function test_owner_reject_waits_for_confirmed_status_and_stops_after_epoch_change() {
            var panel = fresh(true)
            panel.rejectRequest(record("pending"))
            compare(mockRpc.rejects.length, 1)
            compare(mockRpc.rejects[0]["request-id"], requestId)
            compare(mockRpc.rejects[0]["expected-policy-revision"], revision)
            compare(canvas.statusLine, "")
            mockRpc.callbacks["reject-" + mockRpc.serial](true, {"outcome":"decided", "request":record("rejected")})
            compare(canvas.statusLine, "The service confirmed the request was declined.")
            mockRpc.callbacks[mockRpc.lastList](true, {"policy": policy(true), "own-requests": [], "owner-inbox": [record("rejected")]})
            panel.rejectRequest(record("rejected"))
            compare(mockRpc.rejects.length, 1)
            var changed = policy(false)
            changed.revision = "9007199254740994"
            canvas.managedPolicyStatus = changed
            panel.rejectRequest(record("pending"))
            compare(mockRpc.rejects.length, 1)
        }
        function test_preview_explains_the_service_plan_without_submitting() {
            var panel = fresh(true)
            compare(panel.previewText({"action": "add"}), "Preview: Add an exact rule")
            compare(panel.previewText({"action": "move"}), "Preview: Move the existing exact rule")
            compare(panel.previewText({"action": "already-matches"}), "Preview: The exact rule already matches")
            compare(panel.previewText({"action": "conflict"}), "Preview: An existing exact rule conflicts")
            compare(panel.previewText(null), "Preview: Preview unavailable")
            compare(mockRpc.submits.length, 0)
            compare(mockRpc.rejects.length, 0)
        }
        function test_recovery_with_same_revision_blocks_owner_decisions() {
            var panel = fresh(true)
            var recovering = policy(true)
            recovering["recovery-required"] = true
            canvas.managedPolicyStatus = recovering
            panel.rejectRequest(record("pending"))
            compare(mockRpc.rejects.length, 0)
            mockRpc.callbacks[mockRpc.lastList](true, {"policy": recovering,
                "own-requests": [], "owner-inbox": [record("pending")]})
            panel.rejectRequest(record("pending"))
            compare(mockRpc.rejects.length, 0)
        }
        function test_list_recovery_updates_window_status() {
            var panel = fresh(false)
            panel.refresh()
            var recovering = policy(false)
            recovering["recovery-required"] = true
            mockRpc.callbacks[mockRpc.lastList](true, {"policy": recovering,
                "own-requests": [], "owner-inbox": null})
            verify(canvas.managedPolicyStatus["recovery-required"])
            verify(panel.recoveryRequired)
            verify(!panel.view.canRequest)
        }
        function test_failed_list_is_visible_until_retry() {
            var panel = fresh(true)
            panel.refresh()
            mockRpc.callbacks[mockRpc.lastList](false, null, "unavailable", "")
            verify(panel.loadFailed)
            compare(panel.answer, null)
            panel.refresh()
            verify(!panel.loadFailed)
            mockRpc.callbacks[mockRpc.lastList](true, {"policy": policy(true),
                "own-requests": [], "owner-inbox": []})
            verify(!panel.loadFailed)
        }
        function test_older_list_reply_cannot_override_newer_status_read() {
            var panel = fresh(false)
            panel.refresh()
            var oldReply = mockRpc.callbacks[mockRpc.lastList]
            var statusSerial = canvas.reserveManagedPolicyStatusRead()
            oldReply(true, {"policy": policy(false), "own-requests": [], "owner-inbox": null})
            compare(panel.answer, null)
            var recovering = policy(false)
            recovering["recovery-required"] = true
            verify(canvas.adoptManagedPolicyStatus(recovering, statusSerial))
            verify(panel.recoveryRequired)
            verify(canvas.managedPolicyStatus["recovery-required"])
        }
    }
}
