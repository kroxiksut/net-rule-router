import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "../lib/plurals.js" as Plurals
import "../lib/pure.js" as Pure
import "../lib/search_navigation.js" as SearchNavigation

// Left navigation rail (extracted from Main.qml). Collapsible sidebar with the
// app icon, collapse toggle, five section buttons, an optional "Revoke admin
// approval" action, and the service footer status. Shared state via `root`
// (the ApplicationWindow); the component root is the Pane so its Layout.*
// bindings drive width inside the parent RowLayout.
Pane {
    id: navigationSidebar

    // ApplicationWindow injected by the caller (`root: window`).
    property var root: null

    // Expansion state of the Rules submenu (list / check-sync / rejected
    // suggestions). Local to the sidebar — collapsing the whole rail hides
    // the submenu regardless of this flag.
    property bool rulesNavExpanded: false

    // Same, for the Settings categories and the Diagnostics pages.
    property bool settingsNavExpanded: false
    property bool diagnosticsNavExpanded: false
    property int searchSelected: 0
    property bool searchOpen: false
    property var searchPreviousFocus: null

    // Track the last control outside search as well as Ctrl+K: a user may
    // enter the field with a mouse or Tab and should still be able to return.
    Connections {
        target: navigationSidebar.root
        ignoreUnknownSignals: true
        function onActiveFocusItemChanged() {
            var current = navigationSidebar.root.activeFocusItem
            var guard = navigationSidebar.root.unsavedChangesGuard
            if (current && current !== navigationSearch && !navigationSidebar.searchOpen
                    && !(guard && guard.visible))
                navigationSidebar.searchPreviousFocus = current
        }
    }

    function searchAvailable(entry) {
        if (!SearchNavigation.supportsRequirements(entry.requires,
                (root.platformProfile || {}).supports || {})) return false
        var conditions = entry.gui_when || []
        for (var i = 0; i < conditions.length; ++i) {
            switch (conditions[i]) {
            case "blockNoticesSupported": if (!root.blockNoticesSupported) return false; break
            case "showNotifications": if (root.prefs.showNotifications === false) return false; break
            case "notifyBlockNotices": if (root.prefs.notifyBlockNotices === false) return false; break
            case "updateCheckAvailable": if (!root.updateCheckAvailable) return false; break
            case "notImplemented": return false
            case "ruleEditsAllowed": if (root.ruleEditsLocked) return false; break
            case "logsFolderAvailable": if (!root.logsFolderAction.enabled) return false; break
            case "emergencyResetScriptAvailable":
                if (!String(((root.context || {}).about || {}).resetScriptPath || "")) return false
                break
            case "notificationsAvailable": if (!root.notificationsController || Number(root.notificationsController.notificationCount || 0) <= 0) return false; break
            case "overlapsAvailable":
                if (!root.ruleOverlapsController ||
                        (root.ruleOverlapsController.overlaps.length === 0 && root.ruleOverlapsController.conflicts.length === 0)) return false
                break
            case "rulesCheckAvailable": if (!rulesCheckAvailable || !rulesCheckDivergence) return false; break
            case "virtualMachinesAvailable":
                if (root.prefs.showVirtualMachinesSection !== true || !root.virtualMachinesController.available) return false
                break
            default: return false
            }
        }
        return true
    }

    function searchUnavailableReason(entry) {
        var conditions = entry.gui_when || []
        for (var i = 0; i < conditions.length; ++i) {
            if (conditions[i] === "notImplemented")
                return root.tr("settings.experimental.in-development", "In development")
        }
        return SearchNavigation.supportsRequirements(entry.requires,
                (root.platformProfile || {}).supports || {})
            ? root.tr("navigation-search.setting-unavailable", "This setting is unavailable in the current state.")
            : root.tr("navigation-search.unavailable", "Unavailable on this platform")
    }

    function searchText(key, fallback) {
        var original = root.tr(key, fallback)
        var primary = String(root.prefs.routePrimaryLabel || "")
        var secondary = String(root.prefs.routeSecondaryLabel || "")
        var template = SearchNavigation.searchTemplate(key, primary, secondary)
        if (!template) return original
        return Pure.formatLogLine(root.tr(template, original), original, {
            primary: primary || root.tr("label.primary", "Main"),
            secondary: secondary || root.tr("label.secondary", "Additional")
        }, [])
    }

    function searchEntries() {
        var catalog = (root.context || {}).searchCatalog || []
        return catalog.filter(function(entry) {
            return entry.surfaces.indexOf("gui") >= 0 && SearchNavigation.guiDestination(entry.id, entry) !== null
        }).map(function(entry) {
            return {
                id: entry.id,
                kind: entry.kind,
                gui_category: entry.gui_category,
                gui_section: entry.gui_section,
                gui_when: entry.gui_when || [],
                requires: entry.requires,
                available: navigationSidebar.searchAvailable(entry),
                unavailableReason: navigationSidebar.searchUnavailableReason(entry),
                title: searchText(entry.title_key, entry.title_fallback),
                path: entry.path_key ? searchText(entry.path_key, entry.path_fallback) : "",
                description: entry.description_key ? searchText(entry.description_key, entry.description_fallback) : "",
                aliases: entry.aliases_key ? searchText(entry.aliases_key, entry.aliases_fallback).split(",") : []
            }
        })
    }

    function searchMatches() {
        if (root.uiRevision < 0) return []
        var entries = searchEntries()
        var ids = SearchNavigation.rank(navigationSearch.text, entries)
        var byId = {}
        for (var i = 0; i < entries.length; i += 1) byId[entries[i].id] = entries[i]
        return ids.map(function(id) { return byId[id] })
    }

    function activateSearchResult(result) {
        if (!result) return
        var destination = SearchNavigation.guiDestination(result.id, result)
        if (!destination) return
        if (!searchAvailable(result)) {
            root.statusLine = navigationSidebar.searchUnavailableReason(result)
            return
        }
        searchOpen = false
        if (destination.action === "check-rules-sync") {
            navigationSearch.text = ""
            root.driftController._driftRecheckNow(true)
            return
        }
        if (destination.action === "about" || destination.action === "licenses"
                || destination.action === "license-eula" || destination.action === "license-third-party"
                || destination.action === "documentation" || destination.action === "check-updates"
                || destination.action === "load-rules" || destination.action === "export-settings"
                || destination.action === "safe-rollback" || destination.action === "logs-folder"
                || destination.action === "telegram" || destination.action === "notification-center") {
            navigationSearch.text = ""
            if (destination.action === "about") root.aboutAction.trigger()
            else if (destination.action === "licenses") root.openChildWindow(root.licenseWindow)
            else if (destination.action === "license-eula") root.licenseWindow.openOnEulaTab()
            else if (destination.action === "license-third-party") root.licenseWindow.openOnThirdPartyTab()
            else if (destination.action === "documentation")
                Pure.openExternalUrl(Pure.docsPageUrl((root.context.about || {}).docsUrls, root.resolveLanguageId(root.currentLanguage)), true)
            else if (destination.action === "check-updates") root.updateCheckController.checkNow()
            else if (destination.action === "load-rules") root.openLoadRuleListWindow()
            else if (destination.action === "export-settings") root.settingsExportController.chooseAndExport()
            else if (destination.action === "logs-folder") root.logsFolderAction.trigger()
            else if (destination.action === "telegram") Pure.openExternalUrl((root.context.about || {}).communityUrl || "")
            else if (destination.action === "notification-center") root.notificationCenterPopup.open()
            else root.boundFilesController.openSafeRollback()
            return
        }
        root.requestSectionChange(destination.section, function() {
            navigationSearch.text = ""
            if (destination.action === "export-rules") {
                root.boundFilesController.exportCurrentRulesInteractive(null)
            } else if (destination.action === "check-service") {
                root.refreshBackendStatus()
            } else if (destination.action === "open-app-groups") {
                root.openAppGroupRouting()
            } else if (destination.action === "open-suggestions") {
                root.autoRuleSuggestionsController.openAutoRuleSuggestions()
            } else if (destination.action === "open-overlaps") {
                root.ruleOverlapsController.open()
            } else if (destination.action === "section-setting") {
                root.settingsFocusRequest = {
                    id: result.id,
                    context: ({ search: true, section: destination.section, focusOrigin: root.activeFocusItem }),
                    serial: Number(root.settingsFocusRequest.serial || 0) + 1
                }
            } else if (destination.action === "category") {
                root.settingsCategory = destination.category
            } else if (destination.action === "setting") {
                root.settingsCategory = destination.category
                root.settingsFocusRequest = {
                    id: result.id,
                    context: ({ search: true, category: destination.category, focusOrigin: root.activeFocusItem }),
                    serial: Number(root.settingsFocusRequest.serial || 0) + 1
                }
            } else if (destination.action === "leak-protection") {
                root.settingsCategory = "routing"
                root.settingsFocusRequest = {
                    id: "leak-protection",
                    context: ({ search: true }),
                    serial: Number(root.settingsFocusRequest.serial || 0) + 1
                }
            } else if (destination.action === "language") {
                root.settingsCategory = "application"
                root.settingsFocusRequest = {
                    id: "language",
                    context: ({ search: true }),
                    serial: Number(root.settingsFocusRequest.serial || 0) + 1
                }
            } else if (destination.action === "refresh-connections") {
                root.interfacesRolesController.refreshInterfacesFromService()
            } else if (destination.action === "check-site") {
                root.notificationsController.pendingSiteCheckFocus = true
            } else if (destination.action === "add-rule") {
                if (root.ruleEditsLocked) {
                    root.statusLine = root.tr("errors.rules-locked",
                        "Your administrator manages the routing rules on this computer, so they cannot be changed here.")
                    return
                }
                root.editingRule = -1
                root.ruleDialog.resetForEdit()
                root.ruleDialog.open()
            }
        })
    }

    // Both submenus stay open until the user collapses them with the arrow.
    // Auto-collapsing on navigation meant opening one closed the other, and a
    // list the user opened is a list they still want to see on the way back.

    // The comparison needs the service leg, so an unreachable service leaves
    // nothing to compare — disabled rather than hidden so the submenu does not
    // reshuffle under the user.
    readonly property bool rulesCheckAvailable: !!root.backendStatus
        && root.backendStatus.kind === "connected"
    // …and with everything already in agreement the button is shown but does
    // nothing when pressed, so it is not shown at all. A real divergence (rules
    // not applied, or a linked file that no longer matches) brings it back.
    readonly property bool rulesCheckDivergence: root.uiRevision >= 0
        && (root.rulesNotAppliedToService || root.rulesNotSavedToFile)

    // Wide enough for the longest section name with its shortcut in the current
    // language and text size, so a translation is not cut; capped so the page keeps most of the window.
    FontMetrics { id: navTitleMetrics; font: navigationSidebar.root.font }
    FontMetrics {
        id: navShortcutMetrics
        font.family: navigationSidebar.root.font.family
        font.pixelSize: Math.max(11, navigationSidebar.root.font.pixelSize - 1)
    }
    readonly property real expandedWidth: {
        if (root.uiRevision < 0) return 280
        var theme = root.uiTheme
        var buttonPadding = 2 * (theme.spacingMd - theme.spacingXxs)
        var glyph = 20 + theme.spacingMd - theme.spacingXxs
        var shortcut = theme.spacingSm + navShortcutMetrics.advanceWidth("Ctrl+0")
        var widest = 0
        var ids = ["interfaces-routes", "rules", "diagnostics", "logs", "settings"]
        for (var i = 0; i < ids.length; i += 1) {
            var need = navTitleMetrics.advanceWidth(root.sectionTitle(ids[i]))
            if (ids[i] !== "interfaces-routes" && ids[i] !== "logs") need += 28
            if (ids[i] === "rules") need += theme.spacingSm + navTitleMetrics.advanceWidth("999")
            widest = Math.max(widest, need)
        }
        var total = Math.ceil(widest + shortcut + glyph + buttonPadding + 2 * theme.spacingMd + theme.spacingSm)
        return Math.max(280, Math.min(total, root.width * 0.35))
    }
    Layout.preferredWidth: root.sidebarCollapsed ? 64 : expandedWidth
    Layout.minimumWidth: root.sidebarCollapsed ? 64 : 260
    Layout.fillHeight: true
    padding: root.sidebarCollapsed ? root.uiTheme.spacingSm : root.uiTheme.spacingMd
    background: PanelSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusMd }
    Behavior on Layout.preferredWidth { NumberAnimation { duration: 120; easing.type: Easing.OutCubic } }

    ColumnLayout {
        anchors.fill: parent
        spacing: root.uiTheme.spacingMd
        RowLayout {
            Layout.fillWidth: true
            spacing: root.uiTheme.spacingSm
            Image {
                visible: !root.sidebarCollapsed
                Layout.preferredWidth: visible ? 40 : 0
                Layout.preferredHeight: 40
                Layout.alignment: Qt.AlignLeft
                source: root.appIconSource
                sourceSize.width: 40
                sourceSize.height: 40
                fillMode: Image.PreserveAspectFit
                asynchronous: true
            }
            Item {
                visible: !root.sidebarCollapsed
                Layout.fillWidth: true
                Layout.preferredHeight: visible ? navigationSearch.implicitHeight : 0
                ThemedTextField {
                    id: navigationSearch
                    anchors.fill: parent
                    theme: root.uiTheme
                    leftPadding: root.uiTheme.spacingMd + 18
                    placeholderText: root.uiRevision >= 0 ? root.tr("navigation-search.placeholder", "Search and navigate…") : ""
                    accessibleLabel: placeholderText
                    ToolTip.visible: hovered && root.prefs.tooltipsEnabled
                    ToolTip.delay: 400
                    ToolTip.text: root.tr("navigation-search.shortcut", "Ctrl+K")
                    onTextChanged: {
                        navigationSidebar.searchSelected = 0
                        navigationSidebar.searchOpen = text.trim() !== ""
                    }
                    onActiveFocusChanged: if (activeFocus && text.trim() !== "") navigationSidebar.searchOpen = true
                    Keys.onPressed: function(event) {
                        var count = navigationSidebar.searchMatches().length
                        if (event.key === Qt.Key_Down && count > 0) {
                            navigationSidebar.searchSelected = Math.min(count - 1, navigationSidebar.searchSelected + 1)
                            event.accepted = true
                        } else if (event.key === Qt.Key_Up && count > 0) {
                            navigationSidebar.searchSelected = Math.max(0, navigationSidebar.searchSelected - 1)
                            event.accepted = true
                        } else if ((event.key === Qt.Key_Return || event.key === Qt.Key_Enter) && count > 0) {
                            navigationSidebar.activateSearchResult(navigationSidebar.searchMatches()[navigationSidebar.searchSelected])
                            event.accepted = true
                        } else if (event.key === Qt.Key_Escape) {
                            navigationSidebar.searchOpen = false
                            var previous = navigationSidebar.searchPreviousFocus
                            navigationSidebar.searchPreviousFocus = null
                            if (previous && previous.visible && previous.enabled
                                    && typeof previous.forceActiveFocus === "function")
                                previous.forceActiveFocus()
                            event.accepted = true
                        }
                    }
                }
                Image {
                    anchors.left: parent.left
                    anchors.leftMargin: root.uiTheme.spacingSm
                    anchors.verticalCenter: parent.verticalCenter
                    width: 16; height: 16
                    source: root.uiIconSource("search")
                    sourceSize.width: 16; sourceSize.height: 16
                    fillMode: Image.PreserveAspectFit
                    Accessible.ignored: true
                    MouseArea { anchors.fill: parent; onClicked: navigationSearch.forceActiveFocus() }
                }
            }
            SidebarGlyphButton {
                shell: root
                Layout.preferredWidth: 32
                Layout.preferredHeight: 32
                Layout.alignment: Qt.AlignVCenter | Qt.AlignHCenter
                glyph: root.sidebarCollapsed ? "»" : "«"
                glyphPixelSize: Math.max(16, root.font.pixelSize + 2)
                Accessible.name: root.sidebarCollapsed
                    ? root.tr("action.expand-navigation", "Expand navigation")
                    : root.tr("action.collapse-navigation", "Collapse navigation")
                onClicked: root.sidebarCollapsed = !root.sidebarCollapsed
            }
        }
        Label { visible: !root.sidebarCollapsed; Layout.fillWidth: true; text: root.context.windowTitle || "NetRuleRouter"; color: root.textColor; font.bold: true; wrapMode: Text.WordWrap; horizontalAlignment: Text.AlignLeft }
        // The entries scroll, so open submenus in a short window squeeze
        // nothing and never push the service caption below the frame.
        ScrollView {
            id: navScroller
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            contentWidth: availableWidth
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

            ColumnLayout {
                width: navScroller.availableWidth
                spacing: root.uiTheme.spacingMd

                Repeater {
                    model: [
                        "interfaces-routes",
                        "rules",
                        "diagnostics",
                        "logs",
                        "settings"
                    ]
                    delegate: ColumnLayout {
                        id: navEntry
                        Layout.fillWidth: true
                        // A nested layout defaults to fillHeight TRUE, so every entry
                        // claimed a share of the column's spare height and the buttons
                        // drifted apart. Each entry is exactly as tall as its content.
                        Layout.fillHeight: false
                        spacing: 0
                        readonly property bool isRulesEntry: modelData === "rules"
                        readonly property bool isSettingsEntry: modelData === "settings"
                        readonly property bool isDiagnosticsEntry: modelData === "diagnostics"
                        readonly property bool hasSubmenu: navEntry.isRulesEntry || navEntry.isSettingsEntry
                            || navEntry.isDiagnosticsEntry
                        readonly property bool submenuExpanded: navEntry.isRulesEntry
                            ? navigationSidebar.rulesNavExpanded
                            : navEntry.isDiagnosticsEntry
                                ? navigationSidebar.diagnosticsNavExpanded
                                : navigationSidebar.settingsNavExpanded

                        RowLayout {
                            Layout.fillWidth: true
                            Layout.fillHeight: false
                            spacing: 0
                            ThemedButton {
                                id: navButton
                                theme: root.uiTheme
                                Layout.fillWidth: true
                                leftPadding: root.sidebarCollapsed ? root.uiTheme.spacingXs : root.uiTheme.spacingMd - root.uiTheme.spacingXxs
                                rightPadding: root.sidebarCollapsed ? root.uiTheme.spacingXs : root.uiTheme.spacingMd - root.uiTheme.spacingXxs
                                implicitWidth: contentItem.implicitWidth + leftPadding + rightPadding
                                implicitHeight: contentItem.implicitHeight + topPadding + bottomPadding
                                highlighted: root.section === modelData
                                // The ring follows the keyboard, as on the submenu entries.
                                readonly property bool focusShown: visualFocus
                                    || (activeFocus && root.prefs.enhancedFocus === true)
                                // The header always opens the section (unchanged
                                // behaviour); for Rules it also reveals the submenu
                                // below so the newly opened list, check, and
                                // rejected-suggestions entries are discoverable.
                                onClicked: {
                                    root.requestSectionChange(modelData)
                                    if (navEntry.isRulesEntry) navigationSidebar.rulesNavExpanded = true
                                    if (navEntry.isSettingsEntry) navigationSidebar.settingsNavExpanded = true
                                    if (navEntry.isDiagnosticsEntry) navigationSidebar.diagnosticsNavExpanded = true
                                }
                                Accessible.name: root.sectionTitle(modelData)
                                ToolTip.visible: root.sidebarCollapsed && hovered
                                ToolTip.delay: 400
                                ToolTip.text: root.sectionTitle(modelData)
                                background: PanelSurface {
                                    theme: root.uiTheme
                                    cornerRadius: root.uiTheme.radiusSm
                                    color: navButton.highlighted ? root.accentColor : root.panelColor
                                    border.width: navButton.focusShown
                                        ? root.uiTheme.focusBorderWidth : root.uiTheme.borderWidth
                                    border.color: navButton.focusShown
                                        ? (navButton.highlighted
                                               ? root.uiTheme.stateFocusedBorderOnFill
                                               : root.uiTheme.colorButtonOutline)
                                        : navButton.highlighted ? root.uiTheme.stateSelectedBorder : root.uiTheme.stateDefaultBorder
                                    Rectangle {
                                        visible: navButton.focusShown && navButton.highlighted
                                        anchors.fill: parent
                                        anchors.margins: root.uiTheme.focusBorderWidth
                                        radius: Math.max(0, parent.radius - root.uiTheme.focusBorderWidth)
                                        color: "transparent"
                                        border.width: root.uiTheme.borderWidth
                                        border.color: root.uiTheme.stateFocusedInnerOnFill
                                    }
                                }
                                contentItem: RowLayout {
                                    id: navContent
                                    spacing: root.sidebarCollapsed ? 0 : root.uiTheme.spacingMd - root.uiTheme.spacingXxs
                                    // Addresses waiting for an answer. The count lives
                                    // on the "Suggested addresses" entry inside the
                                    // Rules submenu, which is hidden whenever the rail
                                    // is collapsed or the submenu is folded — the
                                    // states the window spends most of its life in. It
                                    // is repeated on the header so "there is something
                                    // to answer" survives them.
                                    readonly property int pendingBadge:
                                        navEntry.isRulesEntry
                                            && (root.sidebarCollapsed || !navigationSidebar.rulesNavExpanded)
                                        ? root.autoRuleSuggestionsController.autoRuleCandidatesPending
                                            + root.ruleOverlapsController.pendingCount
                                        : 0
                                    Label {
                                        Layout.preferredWidth: 20
                                        Layout.fillWidth: root.sidebarCollapsed
                                        text: Pure.sectionGlyph(modelData)
                                        color: navButton.highlighted ? palette.highlightedText : root.accentColor
                                        font.pixelSize: Math.max(16, root.font.pixelSize + 2)
                                        horizontalAlignment: Text.AlignHCenter
                                        Layout.alignment: Qt.AlignVCenter
                                        // A collapsed rail has no room for the number,
                                        // so the glyph itself carries a dot.
                                        Rectangle {
                                            visible: root.sidebarCollapsed && navContent.pendingBadge > 0
                                            width: 8
                                            height: 8
                                            radius: 4
                                            color: root.accentColor
                                            anchors.right: parent.right
                                            anchors.top: parent.top
                                            anchors.rightMargin: -2
                                            anchors.topMargin: -1
                                        }
                                    }
                                    RowLayout {
                                        visible: !root.sidebarCollapsed
                                        Layout.fillWidth: true
                                        spacing: root.uiTheme.spacingSm
                                        Label {
                                            Layout.fillWidth: true
                                            text: root.sectionTitle(modelData)
                                            color: navButton.highlighted ? palette.highlightedText : root.textColor
                                            horizontalAlignment: Text.AlignLeft
                                            elide: Text.ElideRight
                                        }
                                        Label {
                                            visible: navContent.pendingBadge > 0
                                            text: String(navContent.pendingBadge)
                                            color: navButton.highlighted ? palette.highlightedText : root.accentColor
                                            font.bold: true
                                            Accessible.name: Plurals.counted(root.tr, "rules.nav.pending-badge.",
                                                navContent.pendingBadge,
                                                "{count} item in Rules waiting for an answer",
                                                "{count} items in Rules waiting for an answer")
                                        }
                                        Label {
                                            Layout.alignment: Qt.AlignRight | Qt.AlignVCenter
                                            text: modelData === "interfaces-routes" ? "Ctrl+1"
                                                : modelData === "rules" ? "Ctrl+2"
                                                : modelData === "diagnostics" ? "Ctrl+3"
                                                : modelData === "logs" ? "Ctrl+4"
                                                : "Ctrl+,"
                                            color: navButton.highlighted ? palette.highlightedText : root.mutedTextColor
                                            font.pixelSize: Math.max(11, root.font.pixelSize - 1)
                                        }
                                    }
                                }
                            }
                            // Expand/collapse toggle for the submenu, separate from the
                            // header button so "open the section" and "just show the
                            // submenu" stay independent, both reachable by keyboard.
                            SidebarGlyphButton {
                                shell: root
                                visible: navEntry.hasSubmenu && !root.sidebarCollapsed
                                Layout.preferredWidth: visible ? 28 : 0
                                // Matches the header button's height, not a fixed one.
                                Layout.fillHeight: true
                                glyph: navEntry.submenuExpanded ? "▾" : "▸"
                                Accessible.name: navEntry.submenuExpanded
                                    ? root.tr("action.collapse-submenu", "Collapse submenu")
                                    : root.tr("action.expand-submenu", "Expand submenu")
                                onClicked: {
                                    if (navEntry.isRulesEntry) {
                                        navigationSidebar.rulesNavExpanded = !navigationSidebar.rulesNavExpanded
                                    } else if (navEntry.isDiagnosticsEntry) {
                                        navigationSidebar.diagnosticsNavExpanded = !navigationSidebar.diagnosticsNavExpanded
                                    } else {
                                        navigationSidebar.settingsNavExpanded = !navigationSidebar.settingsNavExpanded
                                    }
                                }
                            }
                        }

                        // Settings categories — the list that used to be a rail inside
                        // the section. Selecting one navigates and picks the category
                        // in a single guarded step.
                        ColumnLayout {
                            visible: navEntry.isSettingsEntry && navigationSidebar.settingsNavExpanded
                                && !root.sidebarCollapsed
                            Layout.fillWidth: true
                            Layout.fillHeight: false
                            Layout.leftMargin: root.uiTheme.spacingMd + 20
                            Layout.topMargin: root.uiTheme.spacingXxs
                            spacing: root.uiTheme.spacingXxs

                            Repeater {
                                model: Pure.settingsCategories(root.updateCheckAvailable)
                                delegate: SidebarSubNavButton {
                                    shell: navigationSidebar.root
                                    iconName: modelData.icon || ""
                                    text: root.uiRevision >= 0
                                        ? root.tr(modelData.key, modelData.fallback) : ""
                                    selected: root.section === "settings"
                                        && root.settingsCategory === modelData.id
                                    onClicked: root.openSettingsCategory(modelData.id)
                                }
                            }
                        }

                        // Diagnostics submenu: the live connection trace, what the last
                        // outage blocked, and the cache.
                        ColumnLayout {
                            visible: navEntry.isDiagnosticsEntry && navigationSidebar.diagnosticsNavExpanded
                                && !root.sidebarCollapsed
                            Layout.fillWidth: true
                            Layout.fillHeight: false
                            Layout.leftMargin: root.uiTheme.spacingMd + 20
                            Layout.topMargin: root.uiTheme.spacingXxs
                            spacing: root.uiTheme.spacingXxs

                            SidebarSubNavButton {
                                shell: navigationSidebar.root
                                sectionId: "conn-trace"
                                iconName: "routing"
                                text: root.sectionTitle("conn-trace")
                                onClicked: root.requestSectionChange("conn-trace")
                            }

                            SidebarSubNavButton {
                                shell: navigationSidebar.root
                                sectionId: "outage-blocks"
                                iconName: "routing"
                                text: root.sectionTitle("outage-blocks")
                                onClicked: root.requestSectionChange("outage-blocks")
                            }

                            SidebarSubNavButton {
                                shell: navigationSidebar.root
                                sectionId: "cache"
                                iconName: "cache"
                                text: root.sectionTitle("cache")
                                onClicked: root.requestSectionChange("cache")
                            }
                        }

                        // Rules submenu: the rules list (same destination as the
                        // header), an on-demand file/service compare, and the (stub)
                        // rejected-suggestions history.
                        ColumnLayout {
                            visible: navEntry.isRulesEntry && navigationSidebar.rulesNavExpanded && !root.sidebarCollapsed
                            Layout.fillWidth: true
                            Layout.fillHeight: false
                            Layout.leftMargin: root.uiTheme.spacingMd + 20
                            Layout.topMargin: root.uiTheme.spacingXxs
                            spacing: root.uiTheme.spacingXxs

                            SidebarSubNavButton {
                                shell: navigationSidebar.root
                                sectionId: "rules"
                                iconName: "edit-list"
                                text: root.tr("rules.nav.list", "Rules list")
                                onClicked: root.requestSectionChange("rules")
                            }
                            SidebarSubNavButton {
                                id: rulesCheckSyncButton
                                shell: navigationSidebar.root
                                visible: navigationSidebar.rulesCheckDivergence
                                enabled: navigationSidebar.rulesCheckAvailable
                                sectionId: "rules-check-sync"
                                iconName: "refresh"
                                text: root.tr("rules.nav.check-sync", "Check rules match")
                                onClicked: root.driftController._driftRecheckNow(true)
                                ToolTip.visible: rulesCheckSyncButton.hovered && root.prefs.tooltipsEnabled
                                ToolTip.text: rulesCheckSyncButton.enabled
                                    ? root.tr("rules.state.check-now-tooltip",
                                        "Compare the rules on screen with your rules file and with the service right now.")
                                    : root.tr("rules.state.unknown",
                                        "Not verified — the service isn't reachable right now.")
                            }
                            // Suggested + dismissed addresses, merged into one table
                            // section. Carries the pending count because the whole
                            // point is that nothing pending is lost — a silent entry
                            // would not say there is anything to answer.
                            SidebarSubNavButton {
                                shell: navigationSidebar.root
                                sectionId: "rule-suggestions"
                                iconName: "add"
                                text: root.tr("rules.suggestions.inbox.nav-label", "Suggested addresses")
                                badge: root.autoRuleSuggestionsController.autoRuleCandidatesPending
                                onClicked: root.autoRuleSuggestionsController.openAutoRuleSuggestions()
                            }
                            // Rules of the two routes claiming the same hosts, and the
                            // address conflicts of the applied rules. Hidden while there
                            // are neither; the count is the unconfirmed pairs.
                            SidebarSubNavButton {
                                shell: navigationSidebar.root
                                visible: root.ruleOverlapsController.overlaps.length > 0
                                    || root.ruleOverlapsController.conflicts.length > 0
                                sectionId: "rule-overlaps"
                                iconName: "overlaps"
                                text: root.tr("rules.overlaps.nav-label", "Overlaps")
                                badge: root.ruleOverlapsController.pendingCount
                                Accessible.description: root.ruleOverlapsController.pendingCount > 0
                                    ? Plurals.counted(root.tr, "rules.overlaps.pending-counted.",
                                        root.ruleOverlapsController.pendingCount,
                                        "{count} overlap not confirmed",
                                        "{count} overlaps not confirmed")
                                    : ""
                                onClicked: root.ruleOverlapsController.open()
                            }
                            // Behind the experimental opt-in, and only where a
                            // hypervisor's network or machines exist: with none, there
                            // is nothing on this screen to act on.
                            SidebarSubNavButton {
                                shell: navigationSidebar.root
                                visible: (root.uiRevision >= 0 ? root.prefs.showVirtualMachinesSection === true : false)
                                    && root.virtualMachinesController.available
                                sectionId: "rule-virtual-machines"
                                iconName: "routing"
                                text: root.uiRevision >= 0 ? root.tr("rules.vm.nav-label", "Virtual machines") : ""
                                onClicked: root.requestSectionChange("rule-virtual-machines")
                            }
                        }
                    }
                }
                // Revoke the temporary admin approval granted this session
                // (retires the elevation broker; the next change re-prompts).
                // Directly under Settings so it reads as part of the rail. Shown
                // only when a non-admin GUI obtained approval via the broker:
                // an admin sets up the machine, then hands it to a user who must
                // re-approve to change rules. Hidden while collapsed.
                ThemedButton {
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    Layout.topMargin: root.uiTheme.spacingSm
                    visible: root._brokerSessionElevated && !root.reviewFlowController._isAppElevated()
                        && !root.sidebarCollapsed
                    icon.source: root.uiIconSource("alert-triangle")
                    wrapText: true
                    font.bold: true
                    // Red (danger) styling: this
                    // is a security action that drops the session's admin
                    // approval, so it reads as destructive at a glance.
                    danger: true
                    text: root.tr("action.revoke-admin", "Revoke admin approval")
                    ToolTip.visible: hovered
                    ToolTip.text: root.tr("action.revoke-admin-tooltip",
                        "End the temporary administrator approval granted this session. The next change will ask for approval again.")
                    onClicked: root.reviewFlowController.revokeAdminApproval()
                }
            }
        }
        // Preferred width 0: a wrapping label otherwise votes its one-line width.
        Label { visible: !root.sidebarCollapsed; Layout.fillWidth: true; Layout.preferredWidth: 0; text: root.serviceFooterStatusText(); color: root.mutedTextColor; wrapMode: Text.WordWrap }
    }

    Popup {
        id: navigationSearchPopup
        parent: navigationSidebar
        visible: navigationSidebar.searchOpen && !root.sidebarCollapsed
        popupType: Popup.Item
        modal: false
        focus: false
        width: navigationSidebar.width - navigationSidebar.padding * 2
        height: Math.min(260, Math.max(48, navigationSidebar.searchMatches().length * 36 + 16))
        x: navigationSidebar.padding
        y: navigationSearch.mapToItem(navigationSidebar, 0, navigationSearch.height).y + root.uiTheme.spacingXs
        closePolicy: Popup.CloseOnPressOutside
        onClosed: navigationSidebar.searchOpen = false
        background: PanelSurface { theme: root.uiTheme; cornerRadius: root.uiTheme.radiusMd }
        contentItem: ScrollView {
            clip: true
            contentWidth: availableWidth
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
            ColumnLayout {
            width: navigationSearchPopup.availableWidth
            spacing: root.uiTheme.spacingXxs
            Repeater {
                model: navigationSidebar.searchMatches()
                delegate: ThemedButton {
                    theme: root.uiTheme
                    Layout.fillWidth: true
                    enabled: modelData.available
                    highlighted: index === navigationSidebar.searchSelected
                    text: (modelData.path === "" ? modelData.title : modelData.title + " — " + modelData.path)
                        + (modelData.available ? "" : " — " + modelData.unavailableReason)
                    onClicked: navigationSidebar.activateSearchResult(modelData)
                }
            }
            Label {
                Layout.fillWidth: true
                visible: navigationSidebar.searchMatches().length === 0
                text: root.tr("navigation-search.no-results", "No matching settings or sections")
                color: root.mutedTextColor
                wrapMode: Text.WordWrap
            }
            }
        }
    }

    Shortcut {
        sequence: "Ctrl+K"
        context: Qt.ApplicationShortcut
        onActivated: {
            if (root.sidebarCollapsed) root.sidebarCollapsed = false
            if (root.activeFocusItem !== navigationSearch)
                navigationSidebar.searchPreviousFocus = root.activeFocusItem
            navigationSearch.forceActiveFocus()
            navigationSidebar.searchOpen = navigationSearch.text.trim() !== ""
        }
    }
}
