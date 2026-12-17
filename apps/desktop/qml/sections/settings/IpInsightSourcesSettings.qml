import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../../components"

GroupBox {
    id: panel
    objectName: "ipInsightSources"
    property var root
    property var consent: null
    property bool loading: false
    property bool confirming: false
    property int serial: 0
    readonly property bool connected: root && (root.backendStatus || {}).kind === "connected"
    title: root.tr("ip-insight.sources.title", "IP information sources")

    function validConsent(value) {
        return value && typeof value.allowed === "boolean" && typeof value.lookup_available === "boolean"
                && (value.revision === null ? !value.allowed : typeof value.revision === "string" && /^[a-f0-9]{64}$/.test(value.revision))
    }

    function call(method, payload, callback) {
        if (!connected || !root.rpc || !root.rpc.bridge || typeof root.rpc.bridge[method] !== "function") return false
        var correlation = root.rpc.bridge[method](payload)
        if (!correlation) return false
        root.rpc.registerRpcCallback(correlation, callback)
        return true
    }

    function refresh() {
        var current = ++serial
        consent = null
        confirming = false
        loading = true
        if (!call("rpcIpInsightConsentGet", { provider: "ip2location.io" }, function(ok, value) {
            if (current !== panel.serial) return
            panel.loading = false
            panel.consent = ok && panel.validConsent(value) ? value : null
        })) loading = false
    }

    function save(allowed) {
        if (!consent || loading || !connected) return
        if (allowed ? !confirming || consent.grant_available !== true : !consent.allowed) return
        var expected = consent.revision
        var current = ++serial
        consent = null
        confirming = false
        loading = true
        var finish = function(ok, value) {
            if (current !== panel.serial) return
            panel.loading = false
            panel.consent = ok && panel.validConsent(value) ? value : null
        }
        var update = function(revision) {
            if (current !== panel.serial) return
            if (!panel.call("rpcIpInsightConsentSet", { provider: "ip2location.io", expected_revision: revision, allowed: allowed }, finish)) finish(false, null)
        }
        if (expected !== null) update(expected)
        else if (!call("rpcIpInsightConsentPrepare", { provider: "ip2location.io" }, function(ok, value) {
            if (current !== panel.serial) return
            if (ok && panel.validConsent(value) && value.revision !== null) update(value.revision)
            else finish(false, null)
        })) finish(false, null)
    }

    Component.onCompleted: refresh()
    onVisibleChanged: {
        if (visible && serial > 0) refresh()
        else if (!visible) { serial += 1; consent = null; confirming = false; loading = false }
    }
    onConnectedChanged: {
        serial += 1; consent = null; confirming = false; loading = false
        if (visible && connected) refresh()
    }

    ColumnLayout {
        anchors.left: parent.left
        anchors.right: parent.right
        spacing: panel.root.uiTheme.spacingSm
        Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            color: panel.root.textColor
            text: panel.root.tr("ip-insight.sources.disclosure", "This choice applies only to your account. Allowing IP2Location.io permits sending the additional connection's public IP address to that provider to obtain country, language and time zone information.")
        }
        Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            color: panel.root.mutedTextColor
            text: panel.root.tr("ip-insight.sources.unavailable", "Lookups are unavailable. Saving this choice makes no network request and does not change browser settings.")
        }
        Label {
            Layout.fillWidth: true
            visible: panel.consent !== null && !panel.consent.allowed && panel.consent.grant_available !== true
            wrapMode: Text.WordWrap
            color: panel.root.mutedTextColor
            text: panel.root.tr("ip-insight.sources.grant-unavailable", "Granting permission is unavailable until the service can verify your confirmation.")
        }
        Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            color: panel.root.textColor
            text: panel.loading ? panel.root.tr("settings.browser-extension.loading", "Loading settings…")
                  : !panel.consent ? panel.root.tr("ip-insight.sources.read-failed", "Source choice is unavailable or unsupported by this service. Reload before changing it.")
                  : panel.consent.allowed ? panel.root.tr("ip-insight.sources.allowed", "IP2Location.io: allowed for your account; lookups unavailable.")
                  : panel.root.tr("ip-insight.sources.denied", "IP2Location.io: not allowed for your account.")
        }
        RowLayout {
            ThemedButton {
                theme: panel.root.uiTheme
                enabled: panel.connected && !panel.loading
                text: panel.root.tr("settings.browser-extension.reload", "Reload")
                onClicked: panel.refresh()
            }
            ThemedButton {
                theme: panel.root.uiTheme
                visible: panel.consent !== null && !panel.confirming && (panel.consent.allowed || panel.consent.grant_available === true)
                enabled: panel.connected && !panel.loading
                text: panel.consent && panel.consent.allowed ? panel.root.tr("ip-insight.sources.revoke", "Revoke IP2Location.io permission") : panel.root.tr("ip-insight.sources.allow", "Allow IP2Location.io")
                onClicked: {
                    if (panel.consent.allowed) panel.save(false)
                    else panel.confirming = true
                }
            }
            ThemedButton {
                theme: panel.root.uiTheme
                visible: panel.confirming
                enabled: panel.connected && !panel.loading
                text: panel.root.tr("ip-insight.sources.confirm", "Confirm permission for IP2Location.io")
                onClicked: panel.save(true)
            }
            ThemedButton {
                theme: panel.root.uiTheme
                visible: panel.confirming
                text: panel.root.tr("action.cancel", "Cancel")
                onClicked: panel.confirming = false
            }
        }
    }
}
