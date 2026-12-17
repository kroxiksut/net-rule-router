import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import QtQuick.Dialogs
import "../lib/pure.js" as Pure
import "../lib/rules.js" as Rules

// "Other VPNs (corporate)": a VPN that has to reach its gateway through one
// channel gets an ordinary rule for that gateway. The service lists where the
// program connected lately; the rule goes into the list on screen and reaches
// the service through the usual review and apply.
ColumnLayout {
    id: helper
    property var root
    spacing: root.uiTheme.spacingSm

    property bool _loading: false
    // Bumped by every reset: an answer for an earlier program is dropped.
    property int _findSeq: 0
    property bool _ran: false
    property string _failure: ""
    property bool _observerActive: true
    property int _omitted: 0
    property var _candidates: []
    // Values ticked for a rule, keyed by the address or name itself. Replaced,
    // never mutated, so the bindings that read it re-evaluate.
    property var _selected: ({})
    property var _detected: []
    property bool _detecting: false
    property int _ruleBookRevision: 0
    Connections {
        target: helper.root
        function onRulesModelEdited() { helper._ruleBookRevision += 1 }
    }
    // The rules table is the source of truth, including rules loaded before
    // this panel existed and drafts added by another screen.
    readonly property var _gatewayRows: {
        var revision = helper._ruleBookRevision
        var model = root.rulesModel
        var rows = []
        for (var i = 0; i < model.count; i += 1) {
            var row = model.get(i)
            var program = Rules.vpnGatewayRuleProgram(row)
            if (program !== "") rows.push({
                program: program, value: row.matchValue, route: row.targetRoute,
                enabled: row.enabled
            })
        }
        return rows
    }
    /// The program the gateways are looked up for, as a file name.
    property string _program: ""
    // Found programs, the chosen one even when it was not found, then the two
    // actions. Sentinels cannot clash with a file name: no file is named so.
    readonly property var _programChoices: {
        var list = helper._detected.slice()
        function include(name) {
            if (name !== "" && !list.some(function(item) { return Rules.keyLower(item) === Rules.keyLower(name) }))
                list.push(name)
        }
        helper._gatewayRows.forEach(function(row) { include(row.program) })
        include(helper._program)
        return list.concat([":pick", ":refresh"])
    }
    Component.onCompleted: helper.detect()

    function _chooseProgram(raw) {
        var file = Rules.vpnProgramFileName(raw)
        if (file === "" || file === helper._program) return
        helper._program = file
        helper._reset()
        manualField.text = ""
        var routes = helper._gatewayRows.filter(function(row) {
            return row.enabled && Rules.keyLower(row.program) === Rules.keyLower(file)
        }).map(function(row) { return row.route })
        routeCombo.currentIndex = routes.length > 0 && routes.every(function(route) {
            return route === "primary"
        }) ? 0 : 1
    }
    function _programLabel(item) {
        if (item === ":pick")
            return root.tr("settings.routing.vpn-gateway.pick-file", "Choose the program file…")
        if (item === ":refresh")
            return root.tr("settings.routing.vpn-gateway.refresh", "Refresh the list")
        return Pure.displayText(item)
    }

    readonly property string _route: routeCombo.currentIndex === 0 ? "primary" : "secondary"
    readonly property string _commentTemplate: root.uiRevision >= 0
        ? root.tr("settings.routing.vpn-gateway.rule-comment", "VPN gateway: {program}") : ""

    function _draftFor(value) {
        return Rules.vpnGatewayRuleDraft(value, helper._program, helper._route,
            helper._commentTemplate)
    }
    function _isSelected(value) { return helper._selected[value] === true }
    function _setSelected(value, on) {
        var next = {}
        for (var k in helper._selected) {
            if (helper._selected[k] === true) next[k] = true
        }
        if (on) next[value] = true
        else delete next[value]
        helper._selected = next
    }
    // In list order, the manual entry last; a value is drafted once.
    function _drafts() {
        var out = []
        var seen = {}
        var push = function(value) {
            var d = helper._draftFor(value)
            if (d === null || seen[d["rule-type"] + "|" + d.value] === true) return
            seen[d["rule-type"] + "|" + d.value] = true
            out.push(d)
        }
        for (var i = 0; i < helper._candidates.length; i += 1) {
            var c = helper._candidates[i] || {}
            if (helper._isSelected(String(c.address || ""))) push(String(c.address || ""))
            var host = String(c.hostname || "")
            if (host !== "" && helper._isSelected(host)) push(host)
        }
        if (manualField.text.trim() !== "") push(manualField.text)
        return out
    }
    readonly property var _draftStatuses: {
        var revision = helper._ruleBookRevision
        return helper._drafts().map(function(draft) {
            return { draft: draft, status: Rules.vpnGatewayRuleStatus(draft, root.rulesModel) }
        })
    }
    readonly property var _newDrafts: _draftStatuses.filter(function(item) {
        return item.status === "missing"
    }).map(function(item) { return item.draft })
    function _reset() {
        helper._findSeq += 1
        helper._loading = false
        helper._candidates = []
        helper._selected = ({})
        helper._ran = false
        helper._failure = ""
        helper._omitted = 0
    }

    function find() {
        var program = helper._program
        if (program === "" || helper._loading) return
        if (!root.rpc || typeof root.rpc.rpcVpnGatewayCandidatesList !== "function") return
        helper._reset()
        helper._loading = true
        var seq = helper._findSeq
        var corr = root.rpc.rpcVpnGatewayCandidatesList(program)
        if (!corr) {
            helper._loading = false
            helper._ran = true
            helper._failure = "transport-disconnected"
            return
        }
        root.rpc.registerRpcCallback(corr, function(ok, payload, code, msg) {
            if (seq !== helper._findSeq || program !== helper._program) return
            helper._loading = false
            helper._ran = true
            if (!ok || !payload) {
                helper._failure = String(code || "unknown")
                return
            }
            var list = payload.candidates || []
            helper._candidates = list
            helper._omitted = Number(payload.omitted || 0)
            helper._observerActive = payload["observer-active"] !== false
            // The likeliest gateway is ticked; the user unticks it if wrong.
            if (list.length > 0) helper._setSelected(String(list[0].address || ""), true)
        })
    }

    // The detection list the VPN set-up uses, offered as names to pick from.
    function detect() {
        if (helper._detecting || !root.rpc || typeof root.rpc.rpcVpnDiscover !== "function") return
        var corr = root.rpc.rpcVpnDiscover()
        if (!corr) return
        helper._detecting = true
        root.rpc.registerRpcCallback(corr, function(ok, payload) {
            helper._detecting = false
            if (!ok || !payload) return
            var names = []
            var list = payload.candidates || []
            for (var i = 0; i < list.length; i += 1) {
                var c = list[i] || {}
                if (String(c.source || "") === "kernel-tunnel") continue
                var name = Rules.vpnProgramFileName(c["exe-path"] || c.exePath || "")
                if (name !== "" && names.indexOf(name) < 0) names.push(name)
            }
            helper._detected = names
        })
    }

    function addRules() {
        if (root.ruleEditsLocked || helper._newDrafts.length === 0) return
        root.addRuleDrafts(helper._newDrafts)
    }

    function _candidateText(c) {
        var ports = (c.ports || []).join(", ")
        return root.tr("settings.routing.vpn-gateway.candidate",
            "{address} · ports {ports} · last seen {time}")
            .replace("{address}", String(c.address || ""))
            .replace("{ports}", ports)
            .replace("{time}", Pure.formatTimestamp(c["last-seen-ms"]))
    }

    Label {
        Layout.fillWidth: true
        Layout.preferredWidth: 0
        Layout.topMargin: root.uiTheme.spacingSm
        color: root.textColor
        font.bold: true
        wrapMode: Text.WordWrap
        text: root.uiRevision >= 0
            ? root.tr("settings.routing.vpn-gateway.title", "Other VPNs (corporate)") : ""
    }
    Label {
        Layout.fillWidth: true
        Layout.preferredWidth: 0
        color: root.mutedTextColor
        wrapMode: Text.WordWrap
        font.pixelSize: root.uiTheme.baseFontSizePx - 1
        text: root.uiRevision >= 0
            ? root.tr("settings.routing.vpn-gateway.note",
                "Choose a connection for the VPN gateway. The program helps find its address. The rule applies to traffic to that address from any program and does not switch connections if the chosen one is down.")
            : ""
    }

    Label {
        Layout.fillWidth: true
        color: root.textColor
        font.bold: true
        text: root.tr("settings.routing.vpn-gateway.rules-in-list", "Gateway rules in your list")
    }
    Label {
        Layout.fillWidth: true
        visible: helper._gatewayRows.length === 0
        color: root.mutedTextColor
        text: root.tr("settings.routing.vpn-gateway.no-rules", "No gateway rules added here yet.")
    }
    Repeater {
        model: helper._gatewayRows.slice(0, 8)
        delegate: Label {
            required property var modelData
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            color: root.textColor
            wrapMode: Text.Wrap
            textFormat: Text.PlainText
            text: Pure.displayText(modelData.program) + " · " + Pure.displayText(modelData.value)
                + " → " + root.routeLabel(modelData.route)
                + (modelData.enabled ? "" : " (" + root.tr("label.disabled", "disabled") + ")")
        }
    }
    RowLayout {
        Layout.fillWidth: true
        spacing: root.uiTheme.spacingSm
        Label {
            color: root.textColor
            text: root.uiRevision >= 0
                ? root.tr("settings.routing.vpn-gateway.program", "VPN program") : ""
        }
        ThemedComboBox {
            id: programCombo
            property string searchTargetId: "action.vpn-gateway-helper"
            theme: root.uiTheme
            Layout.fillWidth: true
            Layout.maximumWidth: 460
            model: helper._programChoices
            currentIndex: helper._programChoices.indexOf(helper._program)
            labelResolver: function(item) { return helper._programLabel(String(item)) }
            displayText: root.uiRevision < 0 ? ""
                : helper._program !== "" ? Pure.displayText(helper._program)
                : helper._detecting
                    ? root.tr("settings.routing.vpn-gateway.searching", "Looking for VPN programs…")
                    : root.tr("settings.routing.vpn-gateway.detected", "Pick a VPN program")
            Accessible.name: root.uiRevision >= 0
                ? root.tr("settings.routing.vpn-gateway.program", "VPN program") : ""
            onActivated: function(index) {
                var item = String(helper._programChoices[index] || "")
                if (item === ":pick") programFileDialog.open()
                else if (item === ":refresh") helper.detect()
                else helper._chooseProgram(item)
                currentIndex = helper._programChoices.indexOf(helper._program)
            }
        }
    }
    FileDialog {
        id: programFileDialog
        fileMode: FileDialog.OpenFile
        title: root.tr("settings.routing.vpn-gateway.pick-file-title", "Choose the VPN program")
        nameFilters: (root.platformProfile && root.platformProfile.os === "windows")
            ? [root.tr("settings.routing.vpn-gateway.program-filter", "Programs (*.exe)"),
               root.tr("rules.dialog.all-filter", "All files (*)")]
            : [root.tr("rules.dialog.all-filter", "All files (*)")]
        onAccepted: helper._chooseProgram(Pure.localPathFromFileUrl(selectedFile))
    }

    RowLayout {
        Layout.fillWidth: true
        spacing: root.uiTheme.spacingSm
        Label {
            color: root.textColor
            text: root.uiRevision >= 0
                ? root.tr("settings.routing.vpn-gateway.channel", "Connect it through") : ""
        }
        ThemedComboBox {
            id: routeCombo
            theme: root.uiTheme
            Layout.fillWidth: true
            Layout.maximumWidth: 320
            // A fixed model: rebuilding it on every preference change would
            // reset the choice.
            model: ["primary", "secondary"]
            labelResolver: function(item) { return root.routeLabel(String(item)) }
            currentIndex: 1
            displayText: root.uiRevision >= 0 && currentIndex >= 0
                ? root.routeLabel(currentIndex === 0 ? "primary" : "secondary") : ""
            Accessible.name: root.uiRevision >= 0
                ? root.tr("settings.routing.vpn-gateway.channel", "Connect it through") : ""
        }
        ThemedButton {
            theme: root.uiTheme
            enabled: !helper._loading && helper._program !== ""
            text: root.uiRevision >= 0
                ? root.tr("settings.routing.vpn-gateway.find", "Find gateway addresses") : ""
            onClicked: helper.find()
        }
    }

    Label {
        Layout.fillWidth: true
        Layout.preferredWidth: 0
        visible: text !== ""
        color: helper._failure !== "" ? root.uiTheme.colorDanger : root.mutedTextColor
        wrapMode: Text.WordWrap
        text: {
            if (root.uiRevision < 0) return ""
            if (helper._loading)
                return root.tr("settings.routing.vpn-gateway.finding", "Looking at recent connections...")
            if (!helper._ran) return ""
            if (helper._failure !== "")
                return root.tr("settings.routing.vpn-gateway.failed", "Could not read the connections: ")
                    + (typeof root.ipcErrorLabel === "function"
                        ? root.ipcErrorLabel(helper._failure) : helper._failure)
            if (!helper._observerActive && helper._candidates.length === 0)
                return root.tr("settings.routing.vpn-gateway.observer-off",
                    "On this system NetRuleRouter cannot see where a program connects. Type the gateway address below.")
            if (helper._candidates.length === 0)
                return root.tr("settings.routing.vpn-gateway.empty",
                    "No recent public gateway addresses were found for {program}. Enter the gateway below if it is local or used by another process.")
                    .replace("{program}", Pure.displayText(helper._program))
            return ""
        }
    }

    Repeater {
        model: helper._candidates
        delegate: ColumnLayout {
            required property var modelData
            Layout.fillWidth: true
            spacing: 0
            CheckBox {
                id: addressCheck
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                checked: helper._isSelected(String(modelData.address || ""))
                text: root.uiRevision >= 0 ? helper._candidateText(modelData) : ""
                contentItem: Label {
                    text: addressCheck.text
                    leftPadding: addressCheck.indicator.width + addressCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: helper._setSelected(String(modelData.address || ""), checked)
            }
            CheckBox {
                id: nameCheck
                visible: String(modelData.hostname || "") !== ""
                Layout.fillWidth: true
                Layout.preferredWidth: 0
                Layout.leftMargin: root.uiTheme.spacingLg
                checked: helper._isSelected(String(modelData.hostname || ""))
                text: root.uiRevision >= 0
                    ? root.tr("settings.routing.vpn-gateway.by-name", "By name: {host}")
                        .replace("{host}", Pure.displayText(modelData.hostname))
                    : ""
                contentItem: Label {
                    text: nameCheck.text
                    textFormat: Text.PlainText
                    leftPadding: nameCheck.indicator.width + nameCheck.spacing
                    color: root.textColor
                    wrapMode: Text.WordWrap
                    verticalAlignment: Text.AlignVCenter
                }
                onToggled: helper._setSelected(String(modelData.hostname || ""), checked)
            }
        }
    }
    Label {
        Layout.fillWidth: true
        Layout.preferredWidth: 0
        visible: helper._omitted > 0
        color: root.mutedTextColor
        wrapMode: Text.WordWrap
        text: root.uiRevision >= 0
            ? root.tr("settings.routing.vpn-gateway.omitted", "Addresses not shown: {count}.")
                .replace("{count}", String(helper._omitted))
            : ""
    }

    RowLayout {
        Layout.fillWidth: true
        spacing: root.uiTheme.spacingSm
        ThemedTextField {
            id: manualField
            theme: root.uiTheme
            Layout.fillWidth: true
            Layout.maximumWidth: 320
            placeholderText: root.uiRevision >= 0
                ? root.tr("settings.routing.vpn-gateway.manual-placeholder",
                    "Or type the gateway address or name") : ""
            Accessible.name: placeholderText
            onAccepted: helper.addRules()
        }
        ThemedButton {
            theme: root.uiTheme
            enabled: !root.ruleEditsLocked && helper._newDrafts.length > 0
            text: root.uiRevision >= 0 ? root.tr("settings.routing.vpn-gateway.add", "Add rules") : ""
            onClicked: helper.addRules()
        }
    }
    Label {
        Layout.fillWidth: true
        Layout.preferredWidth: 0
        visible: manualField.text.trim() !== ""
            && helper._program !== ""
            && helper._draftFor(manualField.text) === null
        color: root.uiTheme.colorDanger
        wrapMode: Text.WordWrap
        text: root.uiRevision >= 0
            ? root.tr("settings.routing.vpn-gateway.manual-invalid",
                "This is neither an address nor a host name.") : ""
    }
    Repeater {
        model: helper._draftStatuses.filter(function(item) { return item.status !== "missing" })
        delegate: Label {
            required property var modelData
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            color: modelData.status === "conflict" ? root.uiTheme.colorDanger : root.mutedTextColor
            wrapMode: Text.WordWrap
            textFormat: Text.PlainText
            text: Pure.displayText(modelData.draft.value) + " · "
                + (modelData.status === "conflict"
                    ? root.tr("settings.routing.vpn-gateway.conflict", "Edit the existing rule on the Rules screen to change this gateway.")
                    : root.tr("settings.routing.vpn-gateway.already", "Already in your rules."))
        }
    }
    ThemedButton {
        visible: helper._gatewayRows.length > 8 || helper._draftStatuses.some(function(item) {
            return item.status === "conflict"
        })
        theme: root.uiTheme
        text: root.tr("action.open-rules", "Open rules")
        onClicked: root.requestSectionChange("rules")
    }
    RowLayout {
        Layout.fillWidth: true
        visible: helper._gatewayRows.length > 0 && root.rulesNotAppliedToService
        Label {
            Layout.fillWidth: true
            Layout.preferredWidth: 0
            color: root.mutedTextColor
            wrapMode: Text.WordWrap
            text: root.tr("settings.routing.vpn-gateway.apply-hint",
                "The rules are in your list now. Apply the changes to put them into effect.")
        }
        ThemedButton {
            theme: root.uiTheme
            enabled: !root.ruleEditsLocked
            text: root.tr("rules.action.save-and-review", "Apply…")
            onClicked: root.applyRulesToService()
        }
    }
}
