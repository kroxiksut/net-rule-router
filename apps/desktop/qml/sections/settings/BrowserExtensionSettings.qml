pragma ComponentBehavior: Bound
import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../../components"

// The service-backed editor and browser discovery are connected separately.
// Until then, no inferred browser or preference state is displayed.
ColumnLayout {
    id: panel
    property var root
    property var policy: null
    property var browserInventory: null
    property int inventorySerial: 0
    property bool loading: false
    property int requestSerial: 0
    property bool saving: false
    property bool dirty: false
    property string saveMessage: ""
    property string languageMode: "unknown"
    property string timezoneMode: "unknown"
    property string languageValue: ""
    property string timezoneValue: ""
    property string countryValue: ""
    property bool countryEdited: false
    readonly property var modes: ["unknown", "browser-default", "configured", "follow-route"]
    spacing: root.uiTheme.spacingMd

    function refreshInventory() {
        inventorySerial += 1
        var serial = inventorySerial
        browserInventory = null
        if (!root || !root.rpc || !root.rpc.bridge || typeof root.rpc.bridge.rpcBrowserInventory !== "function") return
        var corr = root.rpc.bridge.rpcBrowserInventory()
        if (!corr) return
        root.rpc.registerRpcCallback(corr, function(ok, payload) {
            if (serial === panel.inventorySerial && ok && payload && Array.isArray(payload.profiles))
                panel.browserInventory = payload
        })
    }

    function browserName(name, installation) {
        var names = { chrome: "Chrome", edge: "Edge", chromium: "Chromium", firefox: "Firefox", opera: "Opera" }
        var browser = name === "yandex" ? root.tr("settings.browser-extension.browser-yandex", "Yandex Browser") : (names[name] || name)
        if (installation === "snap")
            return browser + " (" + root.tr("settings.browser-extension.installation-snap", "Snap") + ")"
        if (installation === "flatpak")
            return browser + " (" + root.tr("settings.browser-extension.installation-flatpak", "Flatpak") + ")"
        if (installation === "native")
            return browser
        return browser + " (" + root.tr("settings.browser-extension.installation-unknown", "installation source unknown") + ")"
    }

    function hasProfile(installation) {
        var profiles = browserInventory ? browserInventory.profiles : []
        return profiles.some(function(profile) {
            return profile.browser === installation.browser && profile.installation === installation.installation
        })
    }

    function hasLauncher(profile) {
        var installations = browserInventory && browserInventory.installations ? browserInventory.installations : []
        return installations.some(function(installation) {
            return profile.browser === installation.browser && profile.installation === installation.installation
        })
    }

    function extensionText(state) {
        if (state === "enabled") return root.tr("settings.browser-extension.entry-enabled", "Listed active")
        if (state === "disabled") return root.tr("settings.browser-extension.entry-disabled", "Listed inactive")
        if (state === "not-listed") return root.tr("settings.browser-extension.entry-not-listed", "Not listed in this profile")
        return root.tr("settings.browser-extension.entry-unknown", "Unknown")
    }

    function extensionVersionText(profile) {
        if (profile.extension !== "enabled" && profile.extension !== "disabled") return ""
        if (profile.extension_version) {
            var status = profile.extension_version_status
            if (status === "matches") return "\n" + root.tr("settings.browser-extension.version-matches", "Extension %1 matches this NRR release").replace("%1", profile.extension_version)
            if (status === "older") return "\n" + root.tr("settings.browser-extension.version-older", "Extension %1 is older than expected by NRR").replace("%1", profile.extension_version)
            if (status === "newer") return "\n" + root.tr("settings.browser-extension.version-newer", "Extension %1 is newer than expected by NRR").replace("%1", profile.extension_version)
        }
        return "\n" + root.tr("settings.browser-extension.version-unknown", "Extension version unknown")
    }

    function refreshPolicy() {
        requestSerial += 1
        var serial = requestSerial
        policy = null
        loading = false
        if (saving) {
            saving = false
            saveMessage = root.tr("settings.browser-extension.save-failed", "Could not save settings. Reload and try again.")
        }
        if ((root.backendStatus || {}).kind !== "connected") return
        if (!root.rpc || !root.rpc.bridge || typeof root.rpc.bridge.rpcBrowserPolicyGet !== "function") return
        var corr = root.rpc.bridge.rpcBrowserPolicyGet({ scope: "secondary" })
        if (!corr) return
        loading = true
        root.rpc.registerRpcCallback(corr, function(ok, payload) {
            if (serial !== panel.requestSerial) return
            panel.loading = false
            if (ok && payload && payload.version === 1 && payload.language && payload.timezone) {
                panel.policy = payload
                panel.dirty = false
                panel.languageMode = panel.modes.indexOf(payload.language.state) >= 0 ? payload.language.state : "unknown"
                panel.timezoneMode = panel.modes.indexOf(payload.timezone.state) >= 0 ? payload.timezone.state : "unknown"
                panel.languageValue = payload.language.value || ""
                panel.timezoneValue = payload.timezone.value || ""
                panel.countryValue = fieldText(payload.country)
                if (!payload.country || payload.country.state !== "configured") panel.countryValue = ""
                panel.countryEdited = false
            }
        })
    }

    function modeText(mode) {
        if (mode === "browser-default") return root.tr("settings.browser-extension.browser-default", "Do not change — use browser settings")
        if (mode === "configured") return root.tr("settings.browser-extension.manual", "Specify a value")
        if (mode === "follow-route") return root.tr("settings.browser-extension.follow", "Choose from the additional connection")
        return root.tr("settings.browser-extension.inherit", "Use inherited settings")
    }

    function wireField(field) {
        if (!field || field.state === "unknown") return null
        if (field.source !== "secondary") return undefined
        if (field.state === "browser-default" || field.state === "follow-route") return { state: field.state }
        if (field.state === "configured" && typeof field.value === "string") return { state: "configured", value: field.value }
        return undefined
    }

    function draftField(mode, value) {
        if (mode === "unknown") return null
        if (mode === "configured") return { state: mode, value: value.trim() }
        return { state: mode }
    }

    function savePolicy() {
        if (!policy || saving || (root.backendStatus || {}).kind !== "connected" || !root.rpc || !root.rpc.bridge || typeof root.rpc.bridge.rpcBrowserPolicySecondarySet !== "function") return
        var oldLanguage = wireField(policy.language)
        var oldTimezone = wireField(policy.timezone)
        if (oldLanguage === undefined || oldTimezone === undefined) return
        var desiredLanguage = draftField(languageMode, languageValue)
        var desiredTimezone = draftField(timezoneMode, timezoneValue)
        if ((languageMode === "configured" && !languageValue.trim()) || (timezoneMode === "configured" && !timezoneValue.trim())) return
        if ((languageMode === "follow-route" && (!oldLanguage || oldLanguage.state !== "follow-route")) ||
                (timezoneMode === "follow-route" && (!oldTimezone || oldTimezone.state !== "follow-route"))) return
        var serial = requestSerial
        var oldCountry = wireField(policy.country)
        if (oldCountry === undefined) return
        var code = countryValue.trim().toUpperCase()
        if (code && !/^[A-Z]{2}$/.test(code)) return
        var desiredCountry = !countryEdited ? oldCountry : code ? { state: "configured", value: code } : null
        var corr = root.rpc.bridge.rpcBrowserPolicySecondarySet({ expected: { language: oldLanguage, timezone: oldTimezone, country: oldCountry }, desired: { language: desiredLanguage, timezone: desiredTimezone, country: desiredCountry } })
        if (!corr) { saveMessage = root.tr("settings.browser-extension.save-failed", "Could not save settings. Reload and try again."); return }
        saving = true
        root.rpc.registerRpcCallback(corr, function(ok, payload, code) {
            if (serial !== panel.requestSerial) return
            panel.saving = false
            if (ok && payload && payload.saved === true) {
                panel.dirty = false
                panel.saveMessage = root.tr("settings.browser-extension.saved", "Saved in NRR; browser application requires separate consent.")
                panel.refreshPolicy()
            } else {
                panel.saveMessage = code === "busy-conflict" ? root.tr("settings.browser-extension.conflict", "Settings may have changed, or the service is busy. Reload before saving.") : root.tr("settings.browser-extension.save-failed", "Could not save settings. Reload and try again.")
            }
        })
    }

    function fieldText(field) {
        if (!field || field.state === "unknown") return root.tr("settings.browser-extension.unknown", "Unknown")
        if (field.source !== "secondary") return root.tr("settings.browser-extension.unknown", "Unknown")
        if (field.state === "browser-default") return root.tr("settings.browser-extension.browser-default", "Do not change — use browser settings")
        if (field.state === "follow-route") return root.tr("settings.browser-extension.follow", "Choose from the additional connection")
        if (field.state === "configured" && typeof field.value === "string") return field.value
        return root.tr("settings.browser-extension.unknown", "Unknown")
    }

    onDirtyChanged: if (root && typeof root.setUnsavedChanges === "function") root.setUnsavedChanges("browser-extension", dirty)
    Component.onCompleted: {
        if (root && typeof root.setRevertCallback === "function")
            root.setRevertCallback("browser-extension", function() { panel.dirty = false; panel.refreshPolicy() })
        refreshPolicy()
        refreshInventory()
    }
    Component.onDestruction: {
        if (root && typeof root.setUnsavedChanges === "function") root.setUnsavedChanges("browser-extension", false)
        if (root && typeof root.setRevertCallback === "function") root.setRevertCallback("browser-extension", null)
    }
    onVisibleChanged: {
        if (visible && requestSerial > 0 && !dirty) { refreshPolicy(); refreshInventory() }
        else if (!visible) {
            requestSerial += 1
            if (saving) { saving = false; saveMessage = root.tr("settings.browser-extension.save-failed", "Could not save settings. Reload and try again.") }
            if (!dirty) policy = null
        }
    }
    Connections {
        target: panel.root
        function onBackendStatusChanged() {
            if (!panel.visible) return
            if (!panel.dirty) panel.refreshPolicy()
            else if ((panel.root.backendStatus || {}).kind !== "connected") {
                panel.requestSerial += 1
                panel.saving = false
                panel.saveMessage = panel.root.tr("settings.browser-extension.offline-draft", "Connection lost; your draft remains here. Reconnect before saving.")
            }
        }
    }

    GroupBox {
        Layout.fillWidth: true
        title: panel.root.tr("settings.browser-extension.regional-title", "Default regional settings")
        ColumnLayout {
            anchors.left: parent.left
            anchors.right: parent.right
            spacing: panel.root.uiTheme.spacingSm
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.textColor
                text: panel.root.tr("settings.browser-extension.scope", "For sites using the additional connection.")
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.textColor
                visible: panel.policy !== null
                text: panel.root.tr("settings.browser-extension.stored", "Last service response; browser application is not confirmed.")
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.mutedTextColor
                visible: panel.policy !== null
                text: panel.root.tr("settings.browser-extension.follow-unavailable", "Automatic selection of country, language and time zone is not available yet. You can enter values manually.")
            }
            Label {
                visible: panel.policy !== null
                color: panel.root.textColor
                text: panel.root.tr("settings.browser-extension.country", "Country (two-letter code)")
            }
            ThemedTextField {
                property string searchTargetId: "setting.browser-extension.country"
                theme: panel.root.uiTheme
                Layout.fillWidth: true
                visible: panel.policy !== null
                enabled: !panel.saving
                maximumLength: 2
                accessibleLabel: panel.root.tr("settings.browser-extension.country", "Country (two-letter code)")
                text: panel.countryValue
                onTextEdited: { panel.countryValue = text; panel.countryEdited = true; panel.dirty = true }
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.textColor
                visible: panel.policy !== null
                text: panel.root.tr("settings.browser-extension.language", "Language")
            }
            ThemedComboBox {
                id: languageCombo
                property string searchTargetId: "setting.browser-extension.language"
                theme: panel.root.uiTheme
                Layout.fillWidth: true
                visible: panel.policy !== null
                enabled: !panel.saving
                accessibleLabel: panel.root.tr("settings.browser-extension.language", "Language")
                model: panel.modes
                currentIndex: Math.max(0, panel.modes.indexOf(panel.languageMode))
                labelResolver: function(item) { return panel.modeText(item) }
                displayText: panel.modeText(panel.languageMode)
                itemEnabledResolver: function(item) { return item !== "follow-route" || panel.languageMode === "follow-route" }
                onActivated: if (languageCombo.model[languageCombo.currentIndex] !== "follow-route" || panel.languageMode === "follow-route") { panel.languageMode = languageCombo.model[languageCombo.currentIndex]; panel.dirty = true }
            }
            ThemedTextField {
                id: languageInput
                property string searchTargetId: "setting.browser-extension.language-value"
                theme: panel.root.uiTheme
                Layout.fillWidth: true
                visible: panel.policy !== null && panel.languageMode === "configured"
                enabled: !panel.saving
                accessibleLabel: panel.root.tr("settings.browser-extension.language", "Language")
                text: panel.languageValue
                onTextEdited: { panel.languageValue = languageInput.text; panel.dirty = true }
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.textColor
                visible: panel.policy !== null
                text: panel.root.tr("settings.browser-extension.timezone", "Time zone")
            }
            ThemedComboBox {
                id: timezoneCombo
                property string searchTargetId: "setting.browser-extension.timezone"
                theme: panel.root.uiTheme
                Layout.fillWidth: true
                visible: panel.policy !== null
                enabled: !panel.saving
                accessibleLabel: panel.root.tr("settings.browser-extension.timezone", "Time zone")
                model: panel.modes
                currentIndex: Math.max(0, panel.modes.indexOf(panel.timezoneMode))
                labelResolver: function(item) { return panel.modeText(item) }
                displayText: panel.modeText(panel.timezoneMode)
                itemEnabledResolver: function(item) { return item !== "follow-route" || panel.timezoneMode === "follow-route" }
                onActivated: if (timezoneCombo.model[timezoneCombo.currentIndex] !== "follow-route" || panel.timezoneMode === "follow-route") { panel.timezoneMode = timezoneCombo.model[timezoneCombo.currentIndex]; panel.dirty = true }
            }
            ThemedTextField {
                id: timezoneInput
                property string searchTargetId: "setting.browser-extension.timezone-value"
                theme: panel.root.uiTheme
                Layout.fillWidth: true
                visible: panel.policy !== null && panel.timezoneMode === "configured"
                enabled: !panel.saving
                accessibleLabel: panel.root.tr("settings.browser-extension.timezone", "Time zone")
                text: panel.timezoneValue
                onTextEdited: { panel.timezoneValue = timezoneInput.text; panel.dirty = true }
            }
            RowLayout {
                visible: panel.policy !== null
                ThemedButton {
                    theme: panel.root.uiTheme
                    enabled: !panel.saving
                    text: panel.root.tr("settings.browser-extension.reload", "Reload")
                    onClicked: {
                        var reload = function() { panel.saveMessage = ""; panel.refreshPolicy() }
                        if (panel.dirty && panel.root.unsavedChangesGuard)
                            panel.root.unsavedChangesGuard.requestAction("generic", reload, panel.root.tr("settings.browser-extension.title", "Browser extension"))
                        else reload()
                    }
                }
                ThemedButton {
                    theme: panel.root.uiTheme
                    enabled: !panel.saving && (panel.root.backendStatus || {}).kind === "connected" && (panel.languageMode !== "configured" || panel.languageValue.trim() !== "") && (panel.timezoneMode !== "configured" || panel.timezoneValue.trim() !== "")
                    text: panel.saving ? panel.root.tr("settings.browser-extension.saving", "Saving…") : panel.root.tr("settings.browser-extension.save", "Save")
                    onClicked: panel.savePolicy()
                }
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                visible: panel.saveMessage !== ""
                color: panel.root.textColor
                text: panel.saveMessage
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.mutedTextColor
                visible: panel.policy === null
                text: panel.loading ? panel.root.tr("settings.browser-extension.loading", "Loading settings…") : panel.root.tr("settings.browser-extension.read-failed", "Could not read settings from the service.")
            }
        }
    }
    IpInsightSourcesSettings { root: panel.root; Layout.fillWidth: true }
    GroupBox {
        Layout.fillWidth: true
        title: panel.root.tr("settings.browser-extension.browsers", "Browsers")
        ColumnLayout {
            anchors.fill: parent
            Repeater {
                model: panel.browserInventory ? panel.browserInventory.profiles : []
                delegate: Label {
                    required property var modelData
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    color: panel.root.textColor
                    text: panel.browserName(modelData.browser, modelData.installation) + " · " + modelData.profile + " — " + panel.extensionText(modelData.extension)
                        + panel.extensionVersionText(modelData)
                        + "\n" + (panel.hasLauncher(modelData) ? panel.root.tr("settings.browser-extension.launcher-found", "Standard browser launcher found.") : panel.root.tr("settings.browser-extension.launcher-unconfirmed", "Browser installation could not be confirmed in standard locations."))
                        + "\n" + panel.root.tr("settings.browser-extension.support-unverified", "Extension support for this browser version is unverified.")
                        + (modelData.extension === "not-listed" ? "\n" + panel.root.tr("settings.browser-extension.install-guidance", "Consider installing the NRR extension after checking the browser's extension page.") : "")
                }
            }
            Repeater {
                model: panel.browserInventory && panel.browserInventory.installations ? panel.browserInventory.installations : []
                delegate: Label {
                    required property var modelData
                    Layout.fillWidth: true
                    visible: !panel.hasProfile(modelData)
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    color: panel.root.mutedTextColor
                    text: panel.browserName(modelData.browser, modelData.installation) + " · " + panel.root.tr("settings.browser-extension.launcher-only", "Standard launcher found; no profile found in supported locations.") + "\n" + panel.root.tr("settings.browser-extension.support-unverified", "Extension support for this browser version is unverified.")
                }
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.mutedTextColor
                text: panel.root.tr("settings.browser-extension.inventory-note", "Chromium checks the development ID; store IDs may differ. Profile entries do not confirm a connection to NRR or applied settings.")
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.mutedTextColor
                text: panel.root.tr("settings.browser-extension.connection-unverified", "Connection to NRR: not verified")
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.mutedTextColor
                text: panel.root.tr("settings.browser-extension.application-unverified", "Browser settings applied: not verified")
            }
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: panel.root.mutedTextColor
                visible: !panel.browserInventory || panel.browserInventory.incomplete || panel.browserInventory.profiles.length === 0
                text: panel.root.tr("settings.browser-extension.browsers-unknown", "Browser and extension status is not available for all profiles.")
            }
            ThemedButton {
                theme: panel.root.uiTheme
                text: panel.root.tr("settings.browser-extension.reload", "Reload")
                onClicked: panel.refreshInventory()
            }
        }
    }
}
