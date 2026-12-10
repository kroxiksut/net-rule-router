// Cleanup for exact rules a wildcard rule already covers.
//
// Wildcards overlap exact hostnames. The launcher reports whether automatic
// removal is available, while this dialog always supports inspection.
//
// Deletions land in the rules table like any manual edit — the user still
// applies them through the normal review flow.

import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Dialog {
    id: dialog
    title: cleanupAvailable ? tr("dialog.rules-overlap.title", "Remove rules already covered")
        : tr("dialog.rules-overlap.review", "Review covered rules")

    modal: true
    popupType: Popup.Item
    header: DialogDragHeader {
        dialog: dialog
        theme: dialog.ownerRoot ? dialog.ownerRoot.uiTheme : null
        titleText: dialog.title
    }
    width: 640
    standardButtons: Dialog.NoButton
    closePolicy: Popup.NoAutoClose

    /// ApplicationWindow that owns the dialog.
    property var ownerRoot: null
    property Item rulesSection: null
    readonly property bool cleanupAvailable: !!(ownerRoot && ownerRoot.automaticRuleCleanupAvailable)
    readonly property var reviewGroups: (ownerRoot && ownerRoot.rulesOverlapReviewGroups) || []
    readonly property bool reviewCollapsed: !cleanupAvailable && !showDetails && reviewGroups.length > 0
    property bool showDetails: true
    property string navigationMessage: ""
    property int reviewRevision: -1
    onAboutToShow: reviewRevision = ownerRoot ? ownerRoot.rulesOverlapSelectionRevision : -1

    /// Pair keys the user ticked for removal.
    property var checkedKeys: []
    property int _checkedRevision: -1

    signal removeRequested(var keys)
    signal keepRequested(var keys)

    function tr(key, fallback) {
        return (ownerRoot && typeof ownerRoot.tr === "function")
            ? ownerRoot.tr(key, fallback) : fallback
    }
    function _theme() { return ownerRoot ? ownerRoot.uiTheme : null }
    function _textColor() { return ownerRoot ? ownerRoot.textColor : "black" }
    function _mutedColor() { return ownerRoot ? ownerRoot.mutedTextColor : "gray" }

    function _pairs() {
        return (ownerRoot && typeof ownerRoot.overlapActionablePairs === "function")
            ? ownerRoot.overlapActionablePairs() : []
    }
    function _deliberate() {
        var all = (ownerRoot && ownerRoot.rulesOverlapPairs) || []
        var out = []
        for (var i = 0; i < all.length; i += 1) {
            if (all[i] && ((!cleanupAvailable && !reviewCollapsed) || all[i].redundant !== true
                    || (cleanupAvailable && all[i]["cleanup-eligible"] !== true)))
                out.push(all[i])
        }
        return out
    }
    function _key(pair) {
        return ownerRoot ? ownerRoot.overlapPairSelectionKey(pair) : ""
    }
    function _routeLabel(role) {
        return (ownerRoot && typeof ownerRoot.routeLabel === "function")
            ? ownerRoot.routeLabel(String(role || "")) : String(role || "")
    }
    function _selectionIsCurrent() {
        return ownerRoot && _checkedRevision === ownerRoot.rulesOverlapSelectionRevision
    }
    function _isChecked(key) {
        return _selectionIsCurrent() && dialog.checkedKeys.indexOf(key) >= 0
    }
    function checkedActionableKeys() {
        return dialog._pairs().map(dialog._key).filter(dialog._isChecked)
    }
    function _setChecked(key, on) {
        var next = []
        if (_selectionIsCurrent()) {
            for (var i = 0; i < dialog.checkedKeys.length; i += 1) {
                if (dialog.checkedKeys[i] !== key) next.push(dialog.checkedKeys[i])
            }
        }
        if (on) next.push(key)
        dialog.checkedKeys = next
        _checkedRevision = ownerRoot ? ownerRoot.rulesOverlapSelectionRevision : -1
    }
    /// Everything spare is ticked on opening: that is the answer the user came
    /// for, and unticking one is cheaper than ticking twenty.
    function selectAllActionable() {
        var pairs = dialog._pairs()
        var keys = []
        for (var i = 0; i < pairs.length; i += 1) keys.push(dialog._key(pairs[i]))
        dialog.checkedKeys = keys
        _checkedRevision = ownerRoot ? ownerRoot.rulesOverlapSelectionRevision : -1
    }

    onOpened: {
        navigationMessage = ""
        showDetails = true
        dialog.selectAllActionable()
    }

    contentItem: ColumnLayout {
        spacing: 10

        Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            color: dialog._textColor()
            text: dialog.cleanupAvailable ? dialog.tr("dialog.rules-overlap.body",
                "These rules name a host that one of your wildcard rules already covers. Removing them changes nothing about where your traffic goes — it only shortens the list.")
                : dialog.tr("dialog.rules-overlap.unavailable",
                    "Automatic cleanup is temporarily unavailable because removing a covered rule can change traffic routing.")
        }

        ScrollView {
            Layout.fillWidth: true
            Layout.preferredHeight: 300
            clip: true
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

            ColumnLayout {
                width: dialog.width - 48
                spacing: 8

                Label {
                    Layout.fillWidth: true
                    visible: dialog._pairs().length > 0
                    wrapMode: Text.Wrap
                    font.bold: true
                    color: dialog._textColor()
                    text: dialog.tr("dialog.rules-overlap.group-spare", "Safe to remove")
                        + " (" + dialog._pairs().length + ")"
                }
                Repeater {
                    model: dialog._pairs()
                    delegate: RowLayout {
                        Layout.fillWidth: true
                        spacing: 8
                        CheckBox {
                            checked: dialog._isChecked(dialog._key(modelData))
                            onToggled: dialog._setChecked(dialog._key(modelData), checked)
                            Accessible.name: String(modelData["covered-host"] || "")
                        }
                        Label {
                            Layout.fillWidth: true
                            wrapMode: Text.WordWrap
                            color: dialog._textColor()
                            text: dialog.tr("dialog.rules-overlap.covered-by",
                                "{host} — already covered by *.{apex}")
                                .replace("{host}", String(modelData["covered-host"] || ""))
                                .replace("{apex}", String(modelData.apex || ""))
                        }
                        Label {
                            color: dialog._mutedColor()
                            font.pixelSize: 11
                            text: dialog._routeLabel(modelData["covered-route"])
                        }
                        ThemedButton {
                            theme: dialog._theme()
                            text: dialog.tr("dialog.rules-overlap.keep", "Keep")
                            ToolTip.visible: hovered
                            ToolTip.text: dialog.tr("dialog.rules-overlap.keep-tooltip",
                                "Leave this rule alone and stop offering it here.")
                            onClicked: {
                                dialog._setChecked(dialog._key(modelData), false)
                                dialog.keepRequested([dialog.ownerRoot.overlapPairKey(modelData)])
                            }
                        }
                    }
                }

                Label {
                    Layout.fillWidth: true
                    Layout.topMargin: 6
                    visible: dialog.cleanupAvailable && dialog._deliberate().length > 0
                    wrapMode: Text.Wrap
                    font.bold: true
                    color: dialog._textColor()
                    text: dialog.tr("dialog.rules-overlap.group-deliberate", "Your call")
                        + " (" + dialog._deliberate().length + ")"
                }
                Label {
                    Layout.fillWidth: true
                    visible: dialog.cleanupAvailable && dialog._deliberate().length > 0
                    wrapMode: Text.WordWrap
                    color: dialog._mutedColor()
                    text: dialog.tr("dialog.rules-overlap.deliberate-body",
                        "These name a host under a wildcard but deny it, or apply only to one program. That is what an exception looks like, so nothing here is removed for you. Rules that send a host over the other connection are listed under Rules → Overlaps.")
                }
                Repeater {
                    model: dialog._deliberate()
                    delegate: ColumnLayout {
                        id: reviewPair
                        readonly property var pair: modelData
                        readonly property var source: dialog.ownerRoot && dialog.ownerRoot.rulesOverlapSourceRows
                            ? dialog.ownerRoot.rulesOverlapSourceRows[JSON.stringify([
                                pair["covered-route"], pair["covered-rule-id"]])] : null
                        Layout.fillWidth: true
                        Layout.leftMargin: 12
                        spacing: 4
                        Label {
                            Layout.fillWidth: true
                            wrapMode: Text.WordWrap
                            color: dialog._textColor()
                            text: dialog.tr("dialog.rules-overlap.exception-line",
                                "{host} ({coveredRoute}) under *.{apex} ({apexRoute})")
                                .replace("{host}", String(modelData["covered-host"] || ""))
                                .replace("{coveredRoute}", dialog._routeLabel(modelData["covered-route"]))
                                .replace("{apex}", String(modelData.apex || ""))
                                .replace("{apexRoute}", dialog._routeLabel(modelData["apex-route"]))
                        }
                        Label {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            wrapMode: Text.WordWrap
                            visible: !dialog.reviewCollapsed && text !== ""
                            color: dialog._mutedColor()
                            text: reviewPair.source && reviewPair.source.comment
                                ? dialog.tr("label.comment", "Comment") + ": " + reviewPair.source.comment : ""
                        }
                        Label {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            wrapMode: Text.WordWrap
                            visible: !dialog.reviewCollapsed && text !== ""
                            color: dialog._mutedColor()
                            text: {
                                var origin = reviewPair.source && reviewPair.source.origin
                                return origin && origin.reason
                                    ? dialog.tr("rules.auto-origin." + origin.reason, origin.reason)
                                        .replace("{site}", String(origin.anchor || dialog.tr(
                                            "tray.auto-rules.site-fallback", "a site you use")))
                                    : ""
                            }
                        }
                        ThemedButton {
                            objectName: "overlapCoveredRuleAction-" + reviewPair.pair["covered-route"]
                                + "-" + reviewPair.pair["covered-rule-id"]
                            theme: dialog._theme()
                            visible: !dialog.cleanupAvailable && !dialog.reviewCollapsed
                            text: dialog.tr("dialog.rules-overlap.go-to-rule", "Go to rule")
                            Accessible.name: text + ": " + String(reviewPair.pair["covered-host"] || "")
                            onClicked: {
                                dialog.navigationMessage = dialog.ownerRoot.focusCoveredRule(
                                    reviewPair.pair, dialog.reviewRevision, dialog.rulesSection)
                                if (dialog.navigationMessage === "") dialog.close()
                            }
                        }
                    }
                }
                Repeater {
                    model: dialog.reviewCollapsed ? dialog.reviewGroups : []
                    delegate: Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        color: dialog._textColor()
                        text: dialog.tr("dialog.rules-overlap.review-group", "*.{apex} ({route}): {n} covered")
                            .replace("{apex}", String(modelData.apex))
                            .replace("{route}", dialog._routeLabel(modelData.route))
                            .replace("{n}", String(modelData.members ? modelData.members.length : modelData.count))
                    }
                }
            }
        }

        Label {
            Layout.fillWidth: true
            visible: !dialog.reviewCollapsed && dialog._pairs().length === 0 && dialog._deliberate().length === 0
            wrapMode: Text.WordWrap
            color: dialog._mutedColor()
            text: dialog.tr("dialog.rules-overlap.empty", "Nothing is covered twice right now.")
        }

        Label {
            Layout.fillWidth: true
            visible: text !== ""
            wrapMode: Text.WordWrap
            color: dialog._textColor()
            text: dialog.navigationMessage
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            ThemedButton {
                objectName: "overlapDetailsToggle"
                theme: dialog._theme()
                visible: !dialog.cleanupAvailable && dialog.reviewGroups.length > 0
                text: dialog.reviewCollapsed ? dialog.tr("action.show-details", "Show details")
                    : dialog.tr("action.hide-details", "Hide details")
                onClicked: dialog.showDetails = !dialog.showDetails
            }
            Item { Layout.fillWidth: true }
            ThemedButton {
                theme: dialog._theme()
                text: dialog.cleanupAvailable ? dialog.tr("action.cancel", "Cancel") : dialog.tr("action.close", "Close")
                onClicked: dialog.close()
            }
            ThemedButton {
                theme: dialog._theme()
                highlighted: true
                visible: dialog.cleanupAvailable
                enabled: dialog.checkedActionableKeys().length > 0
                text: dialog.tr("dialog.rules-overlap.remove", "Remove selected")
                onClicked: dialog.removeRequested(dialog.checkedActionableKeys())
            }
        }
    }
}
