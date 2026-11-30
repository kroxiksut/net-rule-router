import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../../components"
import "../../lib/pure.js" as Pure

GroupBox {
    id: group
    objectName: "search-language-settings"
    property var root
    property int focusSerialHandled: 0
    title: root.tr("settings.group.language", "Language")
    Layout.fillWidth: true

    function takeFocusRequest() {
        var request = root.settingsFocusRequest || {}
        var serial = Number(request.serial || 0)
        if (serial === 0 || serial === focusSerialHandled || request.id !== "language") return
        focusSerialHandled = serial
        focusTimer.restart()
    }

    Component.onCompleted: Qt.callLater(takeFocusRequest)
    Connections {
        target: group.root
        function onSettingsFocusRequestChanged() { group.takeFocusRequest() }
    }
    Timer {
        id: focusTimer
        interval: 200
        repeat: true
        property int passes: 0
        onRunningChanged: if (running) passes = 0
        onTriggered: {
            var request = root.settingsFocusRequest || {}
            if (request.id !== "language" || root.section !== "settings"
                    || root.settingsCategory !== "application") { stop(); return }
            var flick = null
            for (var p = group.parent; p; p = p.parent) {
                if (p["flickableDirection"] !== undefined && p["contentItem"] !== undefined) {
                    flick = p
                    break
                }
            }
            if (flick) {
                var at = languageCombo.mapToItem(flick["contentItem"], 0, 0)
                flick["contentY"] = Math.max(0, Math.min(at.y - root.uiTheme.spacingLg,
                    Math.max(0, flick["contentHeight"] - flick.height)))
            }
            if (passes === 0) {
                languageCombo.forceActiveFocus()
                if ((request.context || {}).search && typeof root.highlightSearchTarget === "function")
                    root.highlightSearchTarget(languageCombo)
            }
            passes += 1
            if (passes >= 3) stop()
        }
    }
    ColumnLayout {
        anchors.left: parent.left
        anchors.right: parent.right
        spacing: root.uiTheme.spacingSm
        Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: root.tr("settings.group.language", "Language")
            color: root.textColor
            font.bold: true
        }
        ThemedComboBox {
            id: languageCombo
            property string searchTargetId: "setting.language"
            accessibleLabel: root.uiRevision >= 0 ? root.tr("settings.group.language", "Language") : ""
            theme: root.uiTheme
            Layout.fillWidth: true
            model: root.availableLanguageIds()
            labelResolver: function(item) { return root.languageLabel(item) }
            displayText: root.uiRevision >= 0 && currentIndex >= 0
                ? root.languageLabel(model[currentIndex]) : ""
            currentIndex: Pure.optionIndexByValue(model, root.resolveLanguageId(root.prefs.language), 0)
            popup.width: root.comboPopupWidth(languageCombo, languageCombo.model, "",
                function(item) { return root.languageLabel(item) })
            onActivated: {
                // Route names the user never renamed are stored empty and follow the language.
                root.updatePrefs({ language: root.resolveLanguageId(model[currentIndex]) })
                // Persist before the tray restarts — it reads the language
                // fresh from disk on spawn, not from this process's memory.
                root.emitPrefs()
                root.restartTrayForLanguageChange()
                root.statusLine = root.tr("status.language-applied", "Interface language was updated.")
            }
        }

        // Locale files that did not load cleanly. A defect inside one file no
        // longer costs the whole language — the affected keys fall back to
        // English and the rest of the file is used — so the user needs to be
        // told which file and which key, here, where the language is chosen.
        ColumnLayout {
            id: localeDiagnosticsBlock
            Layout.fillWidth: true
            spacing: root.uiTheme.spacingXxs

            // Reports worth showing: anything that was not accepted cleanly.
            readonly property var problemReports: {
                var out = []
                var reports = (root.localeDiagnostics || {}).reports || []
                for (var i = 0; i < reports.length; i += 1) {
                    var r = reports[i] || {}
                    var warnings = r.warnings || []
                    var errors = r.errors || []
                    if (warnings.length > 0 || errors.length > 0) out.push(r)
                }
                return out
            }
            property bool expanded: false

            visible: root.uiRevision >= 0 && problemReports.length > 0

            RowLayout {
                Layout.fillWidth: true
                spacing: root.uiTheme.spacingSm
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    color: root.mutedTextColor
                    text: root.tr("settings.language.diagnostics-summary",
                        "%1 locale file(s) reported problems. The affected keys fall back to English; everything else in the file is used.")
                        .arg(localeDiagnosticsBlock.problemReports.length)
                }
                ThemedButton {
                    theme: root.uiTheme
                    flat: true
                    text: localeDiagnosticsBlock.expanded
                        ? root.tr("action.hide-details", "Hide details")
                        : root.tr("action.show-details", "Show details")
                    onClicked: localeDiagnosticsBlock.expanded = !localeDiagnosticsBlock.expanded
                }
            }

            Repeater {
                model: localeDiagnosticsBlock.expanded
                    ? localeDiagnosticsBlock.problemReports : []
                delegate: ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        color: root.textColor
                        font.bold: true
                        text: String(modelData.fileName || modelData.id || "")
                    }
                    Repeater {
                        model: (modelData.errors || []).concat(modelData.warnings || [])
                        delegate: Label {
                            Layout.fillWidth: true
                            wrapMode: Text.WordWrap
                            color: root.mutedTextColor
                            text: "— " + String(modelData)
                        }
                    }
                }
            }
        }
    }
}
