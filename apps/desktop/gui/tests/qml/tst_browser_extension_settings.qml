import QtQuick
import QtTest
import "../../../qml/sections/settings" as Settings
import "../../../qml/theme" as Theme

Item {
    id: canvas
    width: 900
    height: 700
    property var backendStatus: ({ kind: "connected" })
    property var uiTheme: tokens
    property color textColor: tokens.colorText
    property color mutedTextColor: tokens.colorTextMuted
    property var rpc: mockRpc
    property bool dirtyRegistered: false
    property var revertCallback: null
    function setUnsavedChanges(id, dirty) { if (id === "browser-extension") dirtyRegistered = dirty }
    function setRevertCallback(id, callback) { if (id === "browser-extension") revertCallback = callback }
    function tr(key, fallback) { return fallback }
    Theme.ThemeTokens { id: tokens }
    QtObject {
        id: mockBridge
        property var lastUpdate: null
        property var consentCalls: []
        function rpcIpInsightConsentGet(payload) { consentCalls.push({ op: "get", payload: payload }); return "consent-get" }
        function rpcIpInsightConsentPrepare(payload) { consentCalls.push({ op: "prepare", payload: payload }); return "consent-prepare" }
        function rpcIpInsightConsentSet(payload) { consentCalls.push({ op: "set", payload: payload }); return "consent-set" }
        function rpcBrowserPolicyGet(payload) { return "get" }
        function rpcBrowserPolicySecondarySet(payload) { lastUpdate = payload; return "set" }
    }
    QtObject {
        id: mockRpc
        property var bridge: mockBridge
        property var callbacks: ({})
        function registerRpcCallback(id, callback) { callbacks[id] = callback }
    }
    Component { id: panelComponent; Settings.BrowserExtensionSettings { root: canvas } }
    TestCase {
        name: "BrowserExtensionSettings"
        when: windowShown
        function test_source_consent_requires_confirmation_and_preserves_cas() {
            canvas.backendStatus = { kind: "connected" }
            mockBridge.consentCalls = []
            var container = createTemporaryObject(panelComponent, canvas)
            var panel = findChild(container, "ipInsightSources")
            verify(panel !== null)
            var revision = "a".repeat(64)
            mockRpc.callbacks["consent-get"](true, { revision: revision, allowed: false, grant_available: true, lookup_available: false })
            for (var i = 0; i < mockBridge.consentCalls.length; ++i) compare(mockBridge.consentCalls[i].op, "get")
            panel.save(true)
            compare(panel.consent.allowed, false)
            panel.confirming = true
            panel.save(true)
            var last = mockBridge.consentCalls[mockBridge.consentCalls.length - 1]
            compare(last.op, "set")
            compare(last.payload.expected_revision, revision)
            compare(last.payload.allowed, true)
            mockRpc.callbacks["consent-set"](false, null, "busy-conflict")
            compare(panel.consent, null)
            compare(panel.loading, false)
        }

        function test_unverified_source_cannot_be_granted_and_legacy_permission_can_be_revoked() {
            canvas.backendStatus = { kind: "connected" }
            mockBridge.consentCalls = []
            var container = createTemporaryObject(panelComponent, canvas)
            var panel = findChild(container, "ipInsightSources")
            verify(panel !== null)
            var revision = "a".repeat(64)
            mockRpc.callbacks["consent-get"](true, { revision: revision, allowed: false, lookup_available: false })
            var callsBeforeGrant = mockBridge.consentCalls.length
            panel.confirming = true
            panel.save(true)
            compare(mockBridge.consentCalls.length, callsBeforeGrant)

            panel.refresh()
            mockRpc.callbacks["consent-get"](true, { revision: revision, allowed: true, grant_available: false, lookup_available: false })
            panel.save(false)
            var last = mockBridge.consentCalls[mockBridge.consentCalls.length - 1]
            compare(last.op, "set")
            compare(last.payload.expected_revision, revision)
            compare(last.payload.allowed, false)
        }

        function test_source_consent_ignores_reply_after_disconnect() {
            canvas.backendStatus = { kind: "connected" }
            var container = createTemporaryObject(panelComponent, canvas)
            var panel = findChild(container, "ipInsightSources")
            var callback = mockRpc.callbacks["consent-get"]
            canvas.backendStatus = { kind: "disconnected" }
            callback(true, { revision: "a".repeat(64), allowed: true, lookup_available: false })
            compare(panel.consent, null)
            compare(panel.confirming, false)
        }
        function test_draft_survives_disconnect_and_save_keeps_expected_snapshot() {
            canvas.backendStatus = { kind: "connected" }
            mockBridge.lastUpdate = null
            var panel = createTemporaryObject(panelComponent, canvas)
            verify(panel !== null)
            verify(typeof mockRpc.callbacks.get === "function")
            mockRpc.callbacks.get(true, {
                version: 1,
                language: { state: "configured", source: "secondary", value: "en-GB" },
                timezone: { state: "browser-default", source: "secondary" }
            })
            panel.languageValue = "fr-CA"
            panel.dirty = true
            verify(canvas.dirtyRegistered)
            canvas.backendStatus = { kind: "disconnected" }
            compare(panel.languageValue, "fr-CA")
            panel.savePolicy()
            compare(mockBridge.lastUpdate, null)
            canvas.backendStatus = { kind: "connected" }
            panel.savePolicy()
            compare(mockBridge.lastUpdate.expected.language.value, "en-GB")
            compare(mockBridge.lastUpdate.desired.language.value, "fr-CA")
            mockRpc.callbacks.set(false, null, "busy-conflict")
            verify(panel.dirty)
            verify(canvas.dirtyRegistered)
            compare(panel.languageValue, "fr-CA")
            verify(panel.saveMessage.length > 0)
        }
    }
}
