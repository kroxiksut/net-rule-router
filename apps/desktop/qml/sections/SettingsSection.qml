import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../theme"
import "../components"
import "settings"

// Settings is a single content pane: the category list lives in the navigation
// sidebar, so the window already says which category is active and a second
// rail here would be a column of navigation next to a column of navigation.
// Reset and About sit in this pane's footer, anchored below whichever category
// is showing.
//
// The five basic-application groups (General / Appearance / Accessibility /
// Language / Route names) are merged under a single "Application" category
// and stacked vertically — they are tightly related and one short scroll keeps
// the user focused, instead of forcing a click for each of five entries.
RowLayout {
    id: section
    property var root
    spacing: root.uiTheme.spacingMd

    // Chosen in the sidebar; the loaders below key their laziness off it.
    readonly property string activeCategory: root.settingsCategory

    // A target lives with the control, not in a second, central list. The
    // matching category may still be loading when the request arrives.
    function findSearchTarget(item, targetId) {
        if (!item) return null
        if ((item.searchTargetId === targetId || item.searchFallbackTargetId === targetId)
                && item.visible && item.enabled) return item
        var children = item.children || []
        for (var i = 0; i < children.length; ++i) {
            var found = findSearchTarget(children[i], targetId)
            if (found) return found
        }
        return null
    }

    function takeSearchRequest() {
        var request = root.settingsFocusRequest || {}
        var context = request.context || {}
        if (!context.search || !context.category ||
                (String(request.id || "").indexOf("setting.") !== 0 && String(request.id || "").indexOf("action.") !== 0))
            return
        focusSearchTimer.initialFocus = context.focusOrigin || null
        focusSearchTimer.restart()
    }

    Component.onCompleted: Qt.callLater(takeSearchRequest)
    Connections {
        target: section.root
        function onSettingsFocusRequestChanged() { section.takeSearchRequest() }
    }
    Timer {
        id: focusSearchTimer
        interval: 100
        repeat: true
        property int attempts: 0
        property var initialFocus: null
        onRunningChanged: if (running) attempts = 0
        onTriggered: {
            var request = root.settingsFocusRequest || {}
            var context = request.context || {}
            if (root.section !== "settings" || root.settingsCategory !== context.category) {
                stop()
                return
            }
            // A later deliberate focus change wins over the old request,
            // including when both controls are in the same category.
            if (root.activeFocusItem && root.activeFocusItem !== initialFocus) {
                stop()
                return
            }
            attempts += 1
            var target = section.findSearchTarget(section, request.id)
            if (target && target.visible && target.enabled) {
                var isScrollable = false
                for (var ancestor = target; ancestor; ancestor = ancestor.parent) {
                    if (ancestor === settingsScroll.contentItem) { isScrollable = true; break }
                }
                if (isScrollable) {
                    var position = target.mapToItem(settingsScroll.contentItem, 0, 0)
                    // The control can exist before its lazy layout updates the scroll extent.
                    if (position.y + target.height > settingsScroll.contentItem.contentHeight) {
                        target = null
                    } else {
                        settingsScroll.contentItem.contentY = Math.max(0, Math.min(position.y - root.uiTheme.spacingLg,
                            Math.max(0, settingsScroll.contentItem.contentHeight - settingsScroll.availableHeight)))
                    }
                }
            } else {
                target = null
            }
            if (target) {
                if (typeof target.focusSearchTarget === "function") target.focusSearchTarget()
                else target.forceActiveFocus()
                if (typeof root.highlightSearchTarget === "function") root.highlightSearchTarget(target)
                stop()
                return
            }
            if (attempts >= 50) {
                root.statusLine = root.tr("navigation-search.setting-unavailable", "This setting is unavailable in the current state.")
                stop()
            }
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        Layout.fillHeight: true
        spacing: root.uiTheme.spacingSm

        ScrollView {
            id: settingsScroll
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            // Bind contentWidth to the available viewport width so the
            // child ColumnLayout takes the full pane width (otherwise
            // ScrollView leaves the content at implicit width and the
            // GroupBoxes do not stretch to follow window resize).
            contentWidth: availableWidth
            ColumnLayout {
                width: settingsScroll.availableWidth
                spacing: root.uiTheme.spacingMd

                // Perf — each category's panels load LAZILY via
                // a per-category Loader instead of being built eagerly and
                // hidden with `visible:`. Previously all ~12 panels (and their
                // live bindings, re-evaluated on every uiRevision/themeRevision
                // bump) instantiated the moment Settings first opened — the
                // dominant cost behind "switching to settings is slow". Now
                // only the active category builds; `keepLoaded` latches so a
                // re-visited category isn't rebuilt, and unvisited categories
                // never cost anything.

                // Synchronous while the window starts, like the sections: an
                // asynchronous first load could stall with an empty pane.
                // "Application" — the five basic-application groups stacked.
                Loader {
                    Layout.fillWidth: true
                    property bool keepLoaded: false
                    active: section.activeCategory === "application" || keepLoaded
                    onActiveChanged: if (active) keepLoaded = true
                    visible: section.activeCategory === "application"
                    asynchronous: root.sectionLoadsAsync
                    sourceComponent: ColumnLayout {
                        width: parent ? parent.width : implicitWidth
                        spacing: root.uiTheme.spacingMd
                        GeneralSettings { root: section.root; Layout.fillWidth: true }
                        AppearanceSettings { root: section.root; Layout.fillWidth: true }
                        AccessibilitySettings { root: section.root; Layout.fillWidth: true }
                        LanguageSettings { root: section.root; Layout.fillWidth: true }
                        RouteLabelsSettings { root: section.root; Layout.fillWidth: true }
                    }
                }

                Loader {
                    Layout.fillWidth: true
                    property bool keepLoaded: false
                    active: section.activeCategory === "notifications" || keepLoaded
                    onActiveChanged: if (active) keepLoaded = true
                    visible: section.activeCategory === "notifications"
                    asynchronous: root.sectionLoadsAsync
                    sourceComponent: NotificationSettings { root: section.root; Layout.fillWidth: true }
                }
                Loader {
                    Layout.fillWidth: true
                    property bool keepLoaded: false
                    active: section.activeCategory === "diagnostics" || keepLoaded
                    onActiveChanged: if (active) keepLoaded = true
                    visible: section.activeCategory === "diagnostics"
                    asynchronous: root.sectionLoadsAsync
                    sourceComponent: ColumnLayout {
                        width: parent ? parent.width : implicitWidth
                        spacing: root.uiTheme.spacingMd
                        DiagnosticsLogsSettings { root: section.root; Layout.fillWidth: true }
                        StorageUsagePanel { root: section.root; Layout.fillWidth: true }
                        VersionCompatSettings { root: section.root; Layout.fillWidth: true }
                    }
                }
                Loader {
                    Layout.fillWidth: true
                    property bool keepLoaded: false
                    active: section.activeCategory === "traffic" || keepLoaded
                    onActiveChanged: if (active) keepLoaded = true
                    visible: section.activeCategory === "traffic"
                    asynchronous: root.sectionLoadsAsync
                    sourceComponent: TrafficStatsSettings {
                        root: section.root
                        Layout.fillWidth: true
                        categoryActive: section.activeCategory === "traffic"
                    }
                }
                Loader {
                    Layout.fillWidth: true
                    property bool keepLoaded: false
                    active: section.activeCategory === "routing" || keepLoaded
                    onActiveChanged: if (active) keepLoaded = true
                    visible: section.activeCategory === "routing"
                    asynchronous: root.sectionLoadsAsync
                    sourceComponent: RoutingSettings { root: section.root; Layout.fillWidth: true }
                }
                Loader {
                    Layout.fillWidth: true
                    property bool keepLoaded: false
                    active: section.activeCategory === "browser-extension" || keepLoaded
                    onActiveChanged: if (active) keepLoaded = true
                    visible: section.activeCategory === "browser-extension"
                    asynchronous: root.sectionLoadsAsync
                    sourceComponent: BrowserExtensionSettings { root: section.root; Layout.fillWidth: true }
                }
                Loader {
                    Layout.fillWidth: true
                    property bool keepLoaded: false
                    active: section.activeCategory === "service" || keepLoaded
                    onActiveChanged: if (active) keepLoaded = true
                    visible: section.activeCategory === "service"
                    asynchronous: root.sectionLoadsAsync
                    sourceComponent: ColumnLayout {
                        width: parent ? parent.width : implicitWidth
                        spacing: root.uiTheme.spacingMd
                        ServiceManagementSettings { root: section.root; Layout.fillWidth: true }
                        ConsolePathSettings { root: section.root; Layout.fillWidth: true }
                    }
                }
                Loader {
                    Layout.fillWidth: true
                    property bool keepLoaded: false
                    active: section.activeCategory === "presets" || keepLoaded
                    onActiveChanged: if (active) keepLoaded = true
                    visible: section.activeCategory === "presets"
                    asynchronous: root.sectionLoadsAsync
                    sourceComponent: PresetSettings { root: section.root; Layout.fillWidth: true }
                }
                Loader {
                    Layout.fillWidth: true
                    property bool keepLoaded: false
                    active: section.activeCategory === "experimental" || keepLoaded
                    onActiveChanged: if (active) keepLoaded = true
                    visible: section.activeCategory === "experimental"
                    asynchronous: root.sectionLoadsAsync
                    sourceComponent: ExperimentalSettings { root: section.root; Layout.fillWidth: true }
                }
                Loader {
                    Layout.fillWidth: true
                    property bool keepLoaded: false
                    active: root.updateCheckAvailable
                        && (section.activeCategory === "updates" || keepLoaded)
                    onActiveChanged: if (active) keepLoaded = true
                    visible: section.activeCategory === "updates"
                    asynchronous: root.sectionLoadsAsync
                    sourceComponent: UpdatesSettings { root: section.root; Layout.fillWidth: true }
                }

                Item { Layout.fillHeight: true }
            }
        }

        // Footer row with global actions. Sits in the right pane so its
        // wide labels never collide with the narrow left rail.
        RowLayout {
            Layout.fillWidth: true
            spacing: root.uiTheme.spacingSm
            ThemedButton {
                property string searchTargetId: "action.reset-application-settings"
                theme: root.uiTheme
                text: root.uiRevision >= 0
                    ? root.tr("action.reset-application-settings", "Reset application settings") : ""
                icon.source: root.uiIconSource("refresh")
                onClicked: root.resetDefaults()
            }
            // Full reset to post-install state
            // (settings + service rules + sidecar + logs). Behind a strong
            // destructive confirm dialog.
            ThemedButton {
                property string searchTargetId: "action.full-reset"
                theme: root.uiTheme
                text: root.tr("action.full-reset", "Full reset…")
                icon.source: root.uiIconSource("reset")
                onClicked: root.fullResetConfirmDialog.open()
            }
            Item { Layout.fillWidth: true }
            ThemedButton {
                theme: root.uiTheme
                text: root.aboutAction.text
                icon.source: root.uiIconSource("about")
                onClicked: root.aboutAction.trigger()
            }
        }
    }
}
