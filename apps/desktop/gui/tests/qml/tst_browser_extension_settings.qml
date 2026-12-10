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
