import QtQuick 2.15

// Locate an explicitly declared target after a lazily loaded section appears.
// Search only focuses the control; it never activates the operation.
Item {
    id: helper
    property var root
    visible: false

    function findTarget(item, targetId) {
        if (!item) return null
        if (item.searchTargetId === targetId && item.visible && item.enabled) return item
        var children = item.children || []
        for (var i = 0; i < children.length; ++i) {
            var found = findTarget(children[i], targetId)
            if (found) return found
        }
        return null
    }

    function takeRequest() {
        var request = root.settingsFocusRequest || {}
        var context = request.context || {}
        if (!context.search || !context.section) return
        waitForTarget.initialFocus = context.focusOrigin || null
        waitForTarget.restart()
    }
    Component.onCompleted: Qt.callLater(takeRequest)
    Connections {
        target: helper.root
        function onSettingsFocusRequestChanged() { helper.takeRequest() }
    }
    Timer {
        id: waitForTarget
        interval: 100
        repeat: true
        property int attempts: 0
        property var initialFocus: null
        onRunningChanged: if (running) attempts = 0
        onTriggered: {
            var request = root.settingsFocusRequest || {}
            var context = request.context || {}
            if (root.section !== context.section || (root.activeFocusItem && root.activeFocusItem !== initialFocus)) {
                stop()
                return
            }
            var target = helper.findTarget(root.contentItem, request.id)
            if (target) {
                for (var parent = target.parent; parent; parent = parent.parent) {
                    if (parent["flickableDirection"] !== undefined && parent["contentItem"] !== undefined) {
                        var at = target.mapToItem(parent["contentItem"], 0, 0)
                        parent["contentY"] = Math.max(0, Math.min(at.y - root.uiTheme.spacingLg,
                            Math.max(0, parent["contentHeight"] - parent.height)))
                        break
                    }
                }
                if (typeof target.focusSearchTarget === "function") target.focusSearchTarget()
                else target.forceActiveFocus()
                if (typeof root.highlightSearchTarget === "function") root.highlightSearchTarget(target)
                stop()
                return
            }
            if (++attempts >= 50) {
                root.statusLine = root.tr("navigation-search.setting-unavailable", "This setting is unavailable in the current state.")
                stop()
            }
        }
    }
}
