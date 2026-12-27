import QtQuick
import QtTest
import "../../../qml/sections/settings" as Settings
import "../../../qml/lib/pure.js" as Pure
import "../../../qml/theme" as Theme

Item {
    id: canvas
    width: 900
    height: 700
    Theme.ThemeTokens { id: tokens }
    property var uiTheme: tokens
    property color textColor: tokens.colorText
    property color mutedTextColor: tokens.colorTextMuted
    property var managedPolicyStatus: null
    property bool managedPolicyStatusAvailable: true
    property bool bridgeAvailable: true
    property bool managedPolicyChangePending: false
    property string statusLine: ""
    property bool deferRefresh: false
    property var refreshCallback: null
    readonly property var managedPolicyView: Pure.managedPolicyView(managedPolicyStatus)
    property var changes: []
    function tr(key, fallback) { return fallback }
    function refreshManagedPolicyStatus(completed) {
        if (typeof completed !== "function") return
        if (deferRefresh) refreshCallback = completed
        else completed(true, managedPolicyStatus)
    }
    function changeManagedPolicy(revision, enabled, owner) {
        changes = changes.concat([{revision: revision, enabled: enabled, owner: owner}])
    }

    Component { id: panelComponent; Settings.ManagedPolicySettings { root: canvas } }
    TestCase {
        name: "ManagedPolicySettings"
        when: windowShown
        function status(enabled, supported, revision) {
            return {"enabled": enabled, "revision": revision,
                "selected-owner": enabled ? "unix:uid:1000" : null,
                "caller-is-owner": enabled, "configuration-supported": supported,
                "enforcement-confirmed": false}
        }
        function fresh(enabled, supported) {
            canvas.changes = []
            canvas.statusLine = ""
            canvas.deferRefresh = false
            canvas.refreshCallback = null
            canvas.managedPolicyStatus = status(enabled, supported, "1")
            return createTemporaryObject(panelComponent, canvas)
        }
        function test_change_requires_review_and_exact_owner() {
            var panel = fresh(false, true)
            verify(panel !== null)
            panel.draftRevision = "1"
            findChild(panel, "managedPolicyOwnerInput").text = "unix:uid:1001"
            panel.reviewChange(true, "unix:uid:1001")
            compare(canvas.changes.length, 0)
            verify(!!panel.reviewedChange)
            panel.confirmReview()
            compare(canvas.changes.length, 1)
            compare(canvas.changes[0].revision, "1")
            compare(canvas.changes[0].owner, "unix:uid:1001")
            verify(canvas.changes[0].enabled)
        }
        function test_status_refresh_cancels_pending_review() {
            var panel = fresh(true, true)
            verify(panel !== null)
            panel.reviewChange(false, "")
            verify(!!panel.reviewedChange)
            canvas.managedPolicyStatus = status(true, true, "2")
            compare(panel.reviewedChange, null)
            panel.confirmReview()
            compare(canvas.changes.length, 0)
        }
        function test_unsupported_mode_cannot_open_or_confirm() {
            var panel = fresh(false, false)
            verify(panel !== null)
            panel.draftRevision = "1"
            panel.reviewChange(true, "unix:uid:1001")
            compare(panel.reviewedChange, null)
            panel.confirmReview()
            compare(canvas.changes.length, 0)
        }
        function test_changed_owner_cancels_the_review() {
            var panel = fresh(false, true)
            verify(panel !== null)
            panel.draftRevision = "1"
            var input = findChild(panel, "managedPolicyOwnerInput")
            input.text = "unix:uid:1001"
            panel.reviewChange(true, input.text)
            input.text = "unix:uid:1002"
            compare(panel.reviewedChange, null)
            panel.confirmReview()
            compare(canvas.changes.length, 0)
        }
        function test_changed_revision_during_fresh_read_sends_nothing() {
            var panel = fresh(true, true)
            verify(panel !== null)
            canvas.deferRefresh = true
            panel.reviewChange(false, "")
            panel.confirmReview()
            verify(panel.reviewCheckPending)
            compare(canvas.changes.length, 0)
            canvas.managedPolicyStatus = status(true, true, "2")
            canvas.refreshCallback(true, canvas.managedPolicyStatus)
            verify(!panel.reviewCheckPending)
            compare(canvas.changes.length, 0)
            verify(canvas.statusLine !== "")
        }
        function test_failed_fresh_read_sends_nothing() {
            var panel = fresh(true, true)
            verify(panel !== null)
            canvas.deferRefresh = true
            panel.reviewChange(false, "")
            panel.confirmReview()
            canvas.refreshCallback(false, null)
            verify(!panel.reviewCheckPending)
            compare(canvas.changes.length, 0)
            verify(canvas.statusLine !== "")
        }
        function test_cancel_does_not_send_disable() {
            var panel = fresh(true, true)
            verify(panel !== null)
            panel.reviewChange(false, "")
            verify(!!panel.reviewedChange)
            panel.cancelReview()
            panel.confirmReview()
            compare(canvas.changes.length, 0)
        }
    }
}
