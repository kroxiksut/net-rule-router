import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../lib/pure.js" as Pure

GroupBox {
    id: panel
    property var root
    property var answer: null
    property bool expanded: false
    property bool loading: false
    property bool loadFailed: false
    property bool submitting: false
    property int serial: 0
    property string lastRootPolicy: ""
    readonly property bool serviceOnline: root._routingBackendConnected()
    readonly property var view: Pure.managedPolicyView(serviceOnline && answer !== null ? answer.policy : null)
    readonly property bool recoveryRequired: view.recoveryRequired
        || Pure.managedPolicyView(root.managedPolicyStatus).recoveryRequired
    readonly property var ownRequests: answer !== null ? (answer["own-requests"] || []) : []
    readonly property var ownerInbox: answer !== null ? (answer["owner-inbox"] || null) : null
    title: root.tr("managed-policy.requests.title", "Managed policy requests")
    Layout.fillWidth: true

    function invalidate() {
        serial += 1
        answer = null
        loading = false
        loadFailed = false
        submitting = false
        if (addressField) addressField.text = ""
        if (routeBox) routeBox.currentIndex = -1
        if (reasonBox) reasonBox.currentIndex = -1
    }

    function policyIdentity(status) {
        if (!status) return ""
        return JSON.stringify([status.revision, status.enabled, status["selected-owner"],
            status["caller-is-owner"], status["recovery-required"] === true,
            status["configuration-supported"], status["enforcement-confirmed"]])
    }

    function refresh() {
        if (loading || submitting || !serviceOnline || typeof root.rpc.rpcManagedPolicyRequestsList !== "function") return
        var corr = root.rpc.rpcManagedPolicyRequestsList()
        if (!corr) { answer = null; loadFailed = true; return }
        var statusSerial = typeof root.reserveManagedPolicyStatusRead === "function"
            ? root.reserveManagedPolicyStatusRead() : 0
        var current = ++serial
        loading = true
        loadFailed = false
        answer = null
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (current !== panel.serial) return
            panel.loading = false
            panel.answer = ok && payload && Pure.managedPolicyView(payload.policy).mode !== "unknown"
                ? payload : null
            panel.loadFailed = panel.answer === null
            if (panel.answer !== null && typeof root.adoptManagedPolicyStatus === "function") {
                var previousIdentity = panel.lastRootPolicy
                panel.lastRootPolicy = panel.policyIdentity(payload.policy)
                if (!root.adoptManagedPolicyStatus(payload.policy, statusSerial)) {
                    panel.lastRootPolicy = previousIdentity
                    panel.answer = null
                }
            }
        })
    }

    Component.onCompleted: {
        lastRootPolicy = policyIdentity(root.managedPolicyStatus)
        refresh()
    }
    onVisibleChanged: if (visible) refresh()
    onServiceOnlineChanged: {
        if (serviceOnline) refresh()
        else invalidate()
    }

    Connections {
        target: panel.root
        ignoreUnknownSignals: true
        function onManagedPolicyStatusChanged() {
            var identity = panel.policyIdentity(root.managedPolicyStatus)
            if (identity !== panel.lastRootPolicy) {
                panel.lastRootPolicy = identity
                panel.invalidate()
                panel.refresh()
            } else if (panel.answer === null && root.managedPolicyStatusAvailable) panel.refresh()
        }
        function onManagedPolicyStatusAvailableChanged() {
            if (!root.managedPolicyStatusAvailable) panel.invalidate()
            else if (panel.answer === null) panel.refresh()
        }
    }

    function reasonLabel(reason) {
        switch (reason) {
        case "manual-access-needed": return root.tr("managed-policy.requests.manual-access-needed", "I need access to this resource")
        case "manual-work-study": return root.tr("managed-policy.requests.manual-work-study", "Needed for work or study")
        case "manual-unavailable": return root.tr("managed-policy.requests.manual-unavailable", "The resource does not open")
        case "manual-connection-quality": return root.tr("managed-policy.requests.manual-connection-quality", "Connection quality problem")
        case "diagnostic-site-unavailable": return root.tr("managed-policy.requests.diagnostic-site-unavailable", "The site check reported a problem")
        default: return root.tr("managed-policy.mode.unknown", "Policy status unavailable")
        }
    }

    function submitRequest() {
        if (!view.canRequest || recoveryRequired || loading || submitting || routeBox.currentIndex < 0 || reasonBox.currentIndex < 0) return
        var address = addressField.text.trim()
        if (address === "") return
        var corr = root.rpc.rpcManagedPolicyRequestsSubmit({
            "expected-revision": String(answer.policy.revision),
            "address": address,
            "desired-route": routeBox.model[routeBox.currentIndex],
            "reason": reasonBox.model[reasonBox.currentIndex]
        })
        if (!corr) return
        submitting = true
        var current = serial
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (current !== panel.serial) return
            panel.submitting = false
            if (!ok) { root.statusLine = root.ipcErrorLabel(code); return }
            var outcome = String((payload || {}).outcome || "")
            if (outcome === "queued" || outcome === "duplicate") {
                addressField.text = ""
                routeBox.currentIndex = -1
                reasonBox.currentIndex = -1
            }
            root.statusLine = root.tr("managed-policy.requests.outcome." + outcome, outcome)
            panel.refresh()
        })
    }

    function rowText(record) {
        return root.tr("managed-policy.requests.row", "{address} · {route} · {status} · {reason}")
            .replace("{address}", Pure.displayText(record.address))
            .replace("{route}", root.routeLabel(record["desired-route"]))
            .replace("{status}", root.tr("managed-policy.requests.status." + record.status, record.status))
            .replace("{reason}", reasonLabel(record.reason))
    }

    function canReject(record) {
        return serviceOnline && !recoveryRequired && view.mode === "managed" && answer !== null
            && answer.policy["caller-is-owner"] === true && ownerInbox !== null
            && !loading && !submitting && record.status === "pending"
            && String(record["owner-revision"]) === String(answer.policy.revision)
    }

    function rejectRequest(record) {
        if (!canReject(record) || typeof root.rpc.rpcManagedPolicyRequestsReject !== "function") return
        var id = String(record.id)
        if (!ownerInbox.some(function(item) { return String(item.id) === id && item.status === "pending" })) return
        var corr = root.rpc.rpcManagedPolicyRequestsReject({
            "request-id": id,
            "expected-policy-revision": String(answer.policy.revision)
        })
        if (!corr) return
        submitting = true
        var current = serial
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (current !== panel.serial) return
            panel.submitting = false
            if (!ok) { root.statusLine = root.ipcErrorLabel(code); panel.refresh(); return }
            var result = payload || {}
            var decided = result.request
            if (result.outcome === "decided" && decided && String(decided.id) === id && decided.status !== "pending") {
                root.statusLine = decided.status === "rejected"
                    ? root.tr("managed-policy.requests.reject-confirmed", "The service confirmed the request was declined.")
                    : root.tr("managed-policy.requests.reject-status-changed", "The request is now {status}.")
                        .replace("{status}", root.tr("managed-policy.requests.status." + decided.status, decided.status))
            } else if (result.outcome === "busy") {
                root.statusLine = root.tr("managed-policy.requests.reject-busy", "A decision is already in progress.")
            } else if (result.outcome === "stale-policy") {
                root.statusLine = root.tr("managed-policy.requests.outcome.stale-policy", "The policy owner or mode changed. Refresh and review the request again.")
            } else {
                root.statusLine = root.tr("managed-policy.requests.reject-not-found", "The request is no longer available.")
            }
            panel.refresh()
        })
    }

    function canApprove(record) {
        var preview = record ? record["review-preview"] : null
        return canReject(record) && view.configurationSupported && view.enforcementConfirmed
            && !!preview
            && typeof preview["base-revision"] === "string"
            && ["add", "move", "already-matches"].indexOf(preview.action) >= 0
    }

    function approveRequest(record) {
        if (!canApprove(record) || typeof root.rpc.rpcManagedPolicyRequestsApprove !== "function") return
        var id = String(record.id)
        var currentRecord = ownerInbox.find(function(item) { return String(item.id) === id })
        if (!currentRecord || !canApprove(currentRecord)
                || currentRecord["review-preview"]["base-revision"] !== record["review-preview"]["base-revision"]) return
        var corr = root.rpc.rpcManagedPolicyRequestsApprove({
            "request-id": id,
            "expected-policy-revision": String(answer.policy.revision),
            "reviewed-base": record["review-preview"]["base-revision"]
        })
        if (!corr) return
        submitting = true
        var current = serial
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (current !== panel.serial) return
            panel.submitting = false
            root.statusLine = ok
                ? root.tr("managed-policy.requests.approve-result." + String((payload || {}).outcome || "unknown"),
                    "The service could not confirm approval.")
                : root.ipcErrorLabel(code)
            panel.refresh()
        })
    }

    function previewText(preview) {
        var action = preview ? preview.action : "unavailable"
        var labels = {
            "add": root.tr("managed-policy.requests.preview.add", "Add an exact rule"),
            "move": root.tr("managed-policy.requests.preview.move", "Move the existing exact rule"),
            "already-matches": root.tr("managed-policy.requests.preview.already-matches", "The exact rule already matches"),
            "conflict": root.tr("managed-policy.requests.preview.conflict", "An existing exact rule conflicts"),
            "unavailable": root.tr("managed-policy.requests.preview.unavailable", "Preview unavailable")
        }
        return root.tr("managed-policy.requests.preview.label", "Preview: {action}")
            .replace("{action}", labels[action] || labels.unavailable)
    }

    Component {
        id: requestDelegate
        ColumnLayout {
            id: row
            width: ListView.view ? ListView.view.width : 0
            spacing: root.uiTheme.spacingXxs
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                textFormat: Text.PlainText
                color: root.textColor
                wrapMode: Text.WordWrap
                text: panel.rowText(modelData)
            }
            Label {
                Layout.fillWidth: true
                visible: row.ListView.view && row.ListView.view.showRequester
                textFormat: Text.PlainText
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.tr("managed-policy.requests.requester", "Requested by {requester}")
                    .replace("{requester}", Pure.displayText(modelData.requester))
            }
            Label {
                Layout.fillWidth: true
                visible: !!modelData.evidence
                textFormat: Text.PlainText
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: root.tr("managed-policy.requests.evidence." + modelData.evidence, String(modelData.evidence || ""))
                    .replace("{status}", String(modelData["http-status"] || ""))
            }
            Label {
                Layout.fillWidth: true
                visible: row.ListView.view && row.ListView.view.showRequester && modelData.status === "pending"
                textFormat: Text.PlainText
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: panel.previewText(modelData["review-preview"])
            }
            ThemedButton {
                theme: root.uiTheme
                visible: row.ListView.view && row.ListView.view.showRequester && modelData.status === "pending"
                    && view.configurationSupported && view.enforcementConfirmed
                enabled: panel.canApprove(modelData)
                text: root.tr("managed-policy.requests.approve", "Approve reviewed request")
                onClicked: panel.approveRequest(modelData)
            }
            ThemedButton {
                theme: root.uiTheme
                visible: row.ListView.view && row.ListView.view.showRequester && modelData.status === "pending"
                enabled: panel.canReject(modelData)
                text: root.tr("managed-policy.requests.reject", "Decline request")
                onClicked: panel.rejectRequest(modelData)
            }
        }
    }

    ColumnLayout {
        anchors.left: parent.left
        anchors.right: parent.right
        spacing: root.uiTheme.spacingSm
        RowLayout {
            Layout.fillWidth: true
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
                text: panel.recoveryRequired
                    ? root.tr("managed-policy.recovery-required", "Managed policy recovery is required. Rule changes, new requests and request decisions are paused until recovery completes.")
                    : view.mode === "managed"
                    ? root.tr("managed-policy.requests.help", "Requests are sent to the policy owner for review. Sending a request does not change any routing rules.")
                    : view.mode === "independent"
                        ? root.tr("managed-policy.requests.disabled", "Managed mode must be active to submit a request.")
                        : root.tr("managed-policy.mode.unknown", "Policy status unavailable")
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("action.refresh", "Refresh")
                enabled: serviceOnline && !loading && !submitting
                onClicked: panel.refresh()
            }
            ThemedButton {
                theme: root.uiTheme
                visible: view.mode === "managed" || ownRequests.length > 0
                text: expanded ? root.tr("action.hide-details", "Hide details") : root.tr("action.show-details", "Show details")
                onClicked: panel.expanded = !panel.expanded
            }
        }

        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            visible: panel.loadFailed
            wrapMode: Text.WordWrap
            color: root.mutedTextColor
            text: root.tr("managed-policy.requests.load-failed", "Could not read managed policy requests. Try Refresh.")
        }

        ColumnLayout {
            visible: panel.expanded && view.canRequest && !panel.recoveryRequired
            Layout.fillWidth: true
            spacing: root.uiTheme.spacingSm
            ThemedTextField {
                id: addressField
                objectName: "managedRequestAddress"
                Layout.fillWidth: true
                theme: root.uiTheme
                accessibleLabel: root.tr("managed-policy.requests.address", "Hostname or IP address")
                placeholderText: accessibleLabel
                maximumLength: 1024
            }
            RowLayout {
                Layout.fillWidth: true
                ThemedComboBox {
                    id: routeBox
                    objectName: "managedRequestRoute"
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    model: ["primary", "secondary"]
                    currentIndex: -1
                    accessibleLabel: root.tr("managed-policy.requests.route", "Requested connection")
                    displayText: currentIndex < 0 ? root.tr("managed-policy.requests.choose-route", "Choose a connection") : root.routeLabel(model[currentIndex])
                    labelResolver: function(value) { return root.routeLabel(value) }
                }
                ThemedComboBox {
                    id: reasonBox
                    objectName: "managedRequestReason"
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    model: ["manual-access-needed", "manual-work-study", "manual-unavailable", "manual-connection-quality"]
                    currentIndex: -1
                    accessibleLabel: root.tr("managed-policy.requests.reason", "Reason")
                    displayText: currentIndex < 0 ? root.tr("managed-policy.requests.choose-reason", "Choose a reason") : panel.reasonLabel(model[currentIndex])
                    labelResolver: function(value) { return panel.reasonLabel(value) }
                }
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("managed-policy.requests.submit", "Send request to owner")
                enabled: view.canRequest && !panel.recoveryRequired && !submitting && !loading && addressField.text.trim() !== ""
                    && routeBox.currentIndex >= 0 && reasonBox.currentIndex >= 0
                onClicked: panel.submitRequest()
            }
        }

        ColumnLayout {
            Layout.fillWidth: true
            visible: panel.expanded && answer !== null
            spacing: root.uiTheme.spacingXxs
            Label { text: root.tr("managed-policy.requests.own", "Your requests"); font.bold: true; color: root.textColor }
            Label { visible: ownRequests.length === 0; text: root.tr("managed-policy.requests.empty", "No requests"); color: root.mutedTextColor }
            ListView {
                Layout.fillWidth: true
                Layout.preferredHeight: Math.min(count, 4) * root.uiTheme.baseFontSizePx * 4
                visible: ownRequests.length > 0
                clip: true
                property bool showRequester: false
                model: ownRequests
                delegate: requestDelegate
                ScrollBar.vertical: ScrollBar {}
            }
            Label { visible: ownerInbox !== null; text: root.tr("managed-policy.requests.inbox", "Requests addressed to you"); font.bold: true; color: root.textColor }
            Label {
                Layout.fillWidth: true
                visible: ownerInbox !== null && ownerInbox.length > 0
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: root.mutedTextColor
                text: root.tr("managed-policy.requests.preview.note", "The preview covers exact rules only. Other rules may affect the final route.")
            }
            Label {
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                visible: ownerInbox !== null && (!view.configurationSupported || !view.enforcementConfirmed)
                wrapMode: Text.WordWrap
                text: root.tr("managed-policy.requests.owner-acceptance-unavailable", "Approving requests is unavailable until applying the owner's routing rule can be confirmed.")
                color: root.mutedTextColor
            }
            Label { visible: ownerInbox !== null && ownerInbox.length === 0; text: root.tr("managed-policy.requests.empty", "No requests"); color: root.mutedTextColor }
            ListView {
                Layout.fillWidth: true
                Layout.preferredHeight: Math.min(count, 4) * root.uiTheme.baseFontSizePx * 4
                visible: ownerInbox !== null && ownerInbox.length > 0
                clip: true
                property bool showRequester: true
                model: ownerInbox || []
                delegate: requestDelegate
                ScrollBar.vertical: ScrollBar {}
            }
        }
    }
}
