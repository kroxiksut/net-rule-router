import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../../components"
import "../../lib/pure.js" as Pure

GroupBox {
    id: panel
    property var root
    property string draftRevision: ""
    property var reviewedChange: null
    property bool reviewedOwnAccount: false
    property bool reviewCheckPending: false
    readonly property string currentRevision: (view.configurationSupported || view.ownerSelectionSupported) && root.managedPolicyStatus
        ? root.managedPolicyStatus.revision : ""
    onCurrentRevisionChanged: draftRevision = ""
    readonly property var view: root.managedPolicyView || Pure.managedPolicyView(null)
    title: root.tr("managed-policy.title", "Managed routing policy")
    Layout.fillWidth: true

    Component.onCompleted: if (typeof root.refreshManagedPolicyStatus === "function") root.refreshManagedPolicyStatus()

    function reviewChange(enabled, owner, ownAccount) {
        if (root.managedPolicyChangePending || reviewCheckPending) return
        if (ownAccount && (!view.ownerCandidate || owner !== view.ownerCandidate)) return
        if (!enabled && view.mode === "independent" && owner === "") return
        var revision = !ownAccount && (enabled || (view.mode === "independent" && owner !== null))
            ? draftRevision : currentRevision
        var request = Pure.managedPolicyChange(root.managedPolicyStatus, revision, enabled, owner)
        if (!request) return
        reviewedOwnAccount = !!ownAccount
        reviewedChange = request
        changeReview.open()
    }

    function cancelReview() {
        reviewedChange = null
        reviewedOwnAccount = false
        changeReview.close()
    }

    function reviewAgain() {
        cancelReview()
        root.statusLine = root.tr("managed-policy.change.review-again",
            "Refresh the policy status and check the owner identifier before trying again.")
    }

    function confirmReview() {
        var request = reviewedChange
        var needsDraft = usesOwnerInput(request)
        var usesCandidate = reviewedOwnAccount
        if (!request || root.managedPolicyChangePending
                || (needsDraft && ownerInput.text.trim() !== request["selected-owner"])
                || (usesCandidate && view.ownerCandidate !== request["selected-owner"])
                || !Pure.managedPolicyChange(root.managedPolicyStatus, request["expected-revision"],
                    request.enabled, request["selected-owner"])) {
            reviewAgain()
            return
        }
        var oldOwner = root.managedPolicyStatus["selected-owner"] || null
        var oldEnabled = root.managedPolicyStatus.enabled
        cancelReview()
        reviewCheckPending = true
        root.refreshManagedPolicyStatus(function(ok, status) {
            if (!panel) return
            panel.reviewCheckPending = false
            if (!ok || !status || panel.root.managedPolicyChangePending
                    || status.enabled !== oldEnabled || (status["selected-owner"] || null) !== oldOwner
                    || (needsDraft && ownerInput.text.trim() !== request["selected-owner"])
                    || (usesCandidate && Pure.managedPolicyView(status).ownerCandidate !== request["selected-owner"])
                    || !Pure.managedPolicyChange(status, request["expected-revision"],
                        request.enabled, request["selected-owner"])) {
                panel.reviewAgain()
                return
            }
            panel.root.changeManagedPolicy(request["expected-revision"], request.enabled, request["selected-owner"])
        })
    }

    function usesOwnerInput(request) {
        return !!request && !reviewedOwnAccount
            && (request.enabled || (view.mode === "independent" && request["selected-owner"] !== null))
    }

    function confirmationText(request) {
        if (!request) return ""
        if (request.enabled) return root.tr("managed-policy.change.confirm-enable", "Apply managed mode for {owner}? Other users will use the owner’s rules.")
            .replace("{owner}", request["selected-owner"])
        if (view.mode === "managed") return root.tr("managed-policy.change.confirm-disable", "Return to independent rule books for all users?")
        return request["selected-owner"] === null
            ? root.tr("managed-policy.change.confirm-clear-owner", "Clear the selected owner? Each user will keep their own rules.")
            : root.tr("managed-policy.change.confirm-save-owner", "Save {owner} as the selected owner? Each user will keep their own rules.")
                .replace("{owner}", request["selected-owner"])
    }

    // A refreshed status invalidates the review even when the displayed owner
    // looks unchanged. The service remains the authority for the final request.
    Connections {
        target: panel.root
        function onManagedPolicyStatusChanged() { panel.cancelReview() }
        function onManagedPolicyStatusAvailableChanged() { panel.cancelReview() }
    }

    function transitionLabel(phase) {
        var labels = {
            "prepared": root.tr("managed-policy.transition.prepared", "Last recorded step: prepared"),
            "guarded": root.tr("managed-policy.transition.guarded", "Last recorded step: guard recorded"),
            "applying": root.tr("managed-policy.transition.applying", "Last recorded step: applying"),
            "verified": root.tr("managed-policy.transition.verified", "Last recorded step: verification recorded"),
            "committed": root.tr("managed-policy.transition.committed", "Last recorded step: committed"),
            "restored": root.tr("managed-policy.transition.restored", "Last recorded step: restored")
        }
        return labels[phase] || ""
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
                wrapMode: Text.WordWrap
                font.bold: true
                text: view.mode === "managed"
                    ? root.tr("managed-policy.mode.managed", "Managed policy configured")
                    : view.mode === "independent"
                        ? root.tr("managed-policy.mode.independent", "Independent rule books")
                        : root.tr("managed-policy.mode.unknown", "Policy status unavailable")
                color: root.textColor
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("action.refresh", "Refresh")
                enabled: root.bridgeAvailable && typeof root.refreshManagedPolicyStatus === "function"
                onClicked: root.refreshManagedPolicyStatus()
            }
        }
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            visible: view.owner !== null
            wrapMode: Text.WordWrap
            textFormat: Text.PlainText
            color: root.textColor
            text: root.tr("managed-policy.owner", "Selected policy owner: {owner}")
                .replace("{owner}", Pure.displayText(view.owner || ""))
        }
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            visible: view.mode !== "unknown" && !view.recoveryRequired
            wrapMode: Text.WordWrap
            color: root.mutedTextColor
            text: view.mode === "independent"
                ? (view.configurationSupported
                    ? root.tr("managed-policy.independent-help", "Managed mode is off. Each user keeps their own rules.")
                    : root.tr("managed-policy.activation-unavailable", "Managed mode is currently unavailable. Each user keeps their own rules even if an owner is selected."))
                : view.rulesLocked
                    ? root.tr("managed-policy.member-help", "Only the appointed owner can change the managed rules. You can ask the owner to review an address.")
                    : root.tr("managed-policy.owner-help", "Your account is the appointed policy owner.")
        }
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            visible: view.recoveryRequired
            text: root.tr("managed-policy.recovery-required", "Managed policy recovery is required. Rule changes, new requests and request decisions are paused until recovery completes.")
            color: root.mutedTextColor
            wrapMode: Text.WordWrap
        }
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            visible: view.recoveryRequired && !!view.lastTransitionPhase
            text: panel.transitionLabel(view.lastTransitionPhase)
            color: root.mutedTextColor
            wrapMode: Text.WordWrap
        }
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            visible: view.recoveryRequired && !!view.lastTransitionPhase
            text: root.tr("managed-policy.transition.note", "The journal does not confirm current network protection.")
            color: root.mutedTextColor
            wrapMode: Text.WordWrap
        }
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            visible: view.mode === "managed" && !view.enforcementConfirmed && !view.recoveryRequired
            text: root.tr("managed-policy.verification-unconfirmed", "Enforcement of this configured mode has not been confirmed.")
            color: root.mutedTextColor
            wrapMode: Text.WordWrap
        }
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            visible: view.mode === "managed" && !view.recoveryRequired && !view.configurationSupported
            text: root.tr("managed-policy.configuration-unavailable", "Changes to managed mode are currently unavailable.")
            color: root.mutedTextColor
            wrapMode: Text.WordWrap
        }
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            visible: view.mode === "independent" && !view.recoveryRequired && !view.ownerSelectionSupported
            text: root.tr("managed-policy.change.selection-needs-admin", "Choosing an owner requires service support and administrator privileges.")
            color: root.mutedTextColor
            wrapMode: Text.WordWrap
        }
        ColumnLayout {
            Layout.fillWidth: true
            visible: view.configurationSupported || view.ownerSelectionSupported
            enabled: !root.managedPolicyChangePending && !panel.reviewCheckPending

            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: root.tr("managed-policy.change.owner-help", "Enter the owner’s OS identifier (a Windows SID or a Unix UID in the form unix:uid:1000). Administrative authority is required.")
                color: root.mutedTextColor
            }
            ThemedTextField {
                id: ownerInput
                objectName: "managedPolicyOwnerInput"
                property string searchTargetId: "setting.managed-policy.owner-id"
                Layout.fillWidth: true
                theme: root.uiTheme
                maximumLength: 184
                placeholderText: root.tr("managed-policy.change.owner-id", "Owner’s OS identifier")
                accessibleLabel: root.tr("managed-policy.change.owner-id", "Owner’s OS identifier")
                onTextEdited: panel.draftRevision = panel.currentRevision
                onTextChanged: if (panel.usesOwnerInput(panel.reviewedChange)
                        && text.trim() !== panel.reviewedChange["selected-owner"]) panel.cancelReview()
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("managed-policy.change.save-owner", "Save owner for later")
                visible: view.ownerSelectionSupported
                enabled: !!ownerInput.text.trim()
                    && !!Pure.managedPolicyChange(root.managedPolicyStatus, panel.draftRevision, false, ownerInput.text.trim())
                onClicked: panel.reviewChange(false, ownerInput.text.trim())
            }
            ThemedButton {
                objectName: "managedPolicyOwnAccount"
                theme: root.uiTheme
                text: root.tr("managed-policy.change.select-my-account", "Select my account")
                visible: view.ownerCandidate !== null && view.ownerCandidate !== view.owner
                enabled: !!view.ownerCandidate
                    && !!Pure.managedPolicyChange(root.managedPolicyStatus, panel.currentRevision, false, view.ownerCandidate)
                onClicked: panel.reviewChange(false, view.ownerCandidate, true)
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("managed-policy.change.clear-owner", "Clear selected owner")
                visible: view.ownerSelectionSupported && view.owner !== null
                enabled: !!Pure.managedPolicyChange(root.managedPolicyStatus, panel.currentRevision, false, null)
                onClicked: panel.reviewChange(false, null)
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("managed-policy.change.apply", "Apply managed mode with this owner")
                visible: view.configurationSupported
                enabled: !!panel.currentRevision
                    && !!Pure.managedPolicyChange(root.managedPolicyStatus, panel.draftRevision, true, ownerInput.text.trim())
                onClicked: panel.reviewChange(true, ownerInput.text.trim())
            }
            ThemedButton {
                theme: root.uiTheme
                text: root.tr("managed-policy.change.disable", "Return to independent rule books")
                visible: view.mode === "managed" && view.configurationSupported
                enabled: !!panel.currentRevision
                onClicked: panel.reviewChange(false, "")
            }
        }
    }

    Dialog {
        id: changeReview
        objectName: "managedPolicyChangeReview"
        modal: true
        popupType: Popup.Item
        anchors.centerIn: parent
        width: Math.min(480, parent ? Math.max(200, parent.width - 32) : 480)
        title: panel.root.tr("action.confirm", "Confirm")
        standardButtons: Dialog.NoButton
        closePolicy: Popup.CloseOnEscape
        onClosed: {
            panel.reviewedChange = null
            panel.reviewedOwnAccount = false
        }
        contentItem: ColumnLayout {
            spacing: panel.root.uiTheme.spacingSm
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.textColor
                textFormat: Text.PlainText
                text: panel.confirmationText(panel.reviewedChange)
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WrapAnywhere
                textFormat: Text.PlainText
                color: panel.root.textColor
                visible: panel.view.mode === "managed" && !!panel.reviewedChange && !panel.reviewedChange.enabled
                text: panel.root.tr("managed-policy.owner", "Selected policy owner: {owner}")
                    .replace("{owner}", visible ? panel.reviewedChange["selected-owner"] : "")
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                ThemedButton {
                    theme: panel.root.uiTheme
                    text: panel.root.tr("action.cancel", "Cancel")
                    onClicked: panel.cancelReview()
                }
                ThemedButton {
                    theme: panel.root.uiTheme
                    text: panel.root.tr("action.confirm", "Confirm")
                    enabled: !!panel.reviewedChange
                    onClicked: panel.confirmReview()
                }
            }
        }
    }
}
