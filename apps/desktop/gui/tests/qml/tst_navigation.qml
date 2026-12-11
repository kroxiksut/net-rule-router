import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtTest
import "../../../qml/components" as Product
import "../../../qml/theme" as ProductTheme
import "../../../qml/lib/search_navigation.js" as SearchNavigation

Item {
    id: canvas
    property var testSettings: ({})
    width: 1100
    height: 760
    property font font: Qt.font({
        family: "Segoe UI",
        pixelSize: tokens.baseFontSizePx
    })
    property var uiTheme: tokens
    property color textColor: tokens.colorText
    property color mutedTextColor: tokens.colorTextMuted
    property color panelColor: tokens.colorPanel
    property color accentColor: tokens.colorAccent
    property bool sidebarCollapsed: false
    property int uiRevision: 1
    property var activeFocusItem: canvas.Window.window ? canvas.Window.window.activeFocusItem : null
    property string section: "settings"
    property string settingsCategory: "routing"
    property var prefs: ({
            enhancedFocus: true,
            tooltipsEnabled: true,
            showVirtualMachinesSection: false
        })
    property var context: ({
            windowTitle: "NetRuleRouter"
        })
    property var platformProfile: ({ supports: { killSwitch: true } })
    property var settingsFocusRequest: ({ id: "", serial: 0 })
    property var interfacesRolesController: ({ refreshInterfacesFromService: function() { canvas.refreshed++ } })
    property var notificationsController: ({ pendingSiteCheckFocus: false })
    property bool ruleEditsLocked: false
    property int editingRule: 0
    property bool ruleDialogOpened: false
    property var ruleDialog: ({ resetForEdit: function() {}, open: function() { canvas.ruleDialogOpened = true } })
    function openAppGroupRouting() {}
    function openChildWindow(child) {}
    function openLoadRuleListWindow() {}
    function refreshBackendStatus() {}
    property var aboutAction: ({ trigger: function() {} })
    property var logsFolderAction: ({ enabled: true, trigger: function() {} })
    property var notificationCenterPopup: ({ open: function() {} })
    property var licenseWindow: ({ openOnEulaTab: function() {}, openOnThirdPartyTab: function() {} })
    property var settingsExportController: ({ chooseAndExport: function() {} })
    property var updateCheckController: ({ checkNow: function() {} })
    property var boundFilesController: ({ openSafeRollback: function() {}, exportCurrentRulesInteractive: function(x) {} })
    property int refreshed: 0
    property string statusLine: ""
    property string appIconSource: ""
    property bool updateCheckAvailable: true
    property bool _brokerSessionElevated: false
    property bool rulesNotAppliedToService: false
    property bool rulesNotSavedToFile: false
    property var backendStatus: ({
            kind: "connected"
        })
    property var driftController: ({
            _driftRecheckNow: function (force) {}
        })
    property var autoRuleSuggestionsController: ({
            autoRuleCandidatesPending: 2,
            openAutoRuleSuggestions: function () {
                canvas.requestSectionChange("rule-suggestions");
            }
        })
    property var ruleOverlapsController: ({
            overlaps: [],
            conflicts: [],
            pendingCount: 0,
            open: function () {
                canvas.requestSectionChange("rule-overlaps");
            }
        })
    property var virtualMachinesController: ({
            available: false
        })
    property var reviewFlowController: ({
            _isAppElevated: function () {
                return false;
            },
            revokeAdminApproval: function () {}
        })
    property int transitions: 0
    function requestSectionChange(id, onArrival) {
        section = id;
        transitions++;
        if (onArrival) onArrival();
        console.log("NAVIGATED", id);
    }
    function openSettingsCategory(id) {
        settingsCategory = id;
        requestSectionChange("settings");
        console.log("CATEGORY", id);
    }
    function serviceFooterStatusText() {
        return "Service ready";
    }
    function uiIconSource(name) {
        return testSettings.assets + "/icons/ui/" + name + ".svg";
    }
    function uiIconSourceOnAccent(name) {
        return testSettings.assets + "/icons/ui-hc/" + name + ".svg";
    }
    function tr(key, fallback) {
        var v = testSettings.locale;
        var p = key.split(".");
        for (var i = 0; i < p.length; i++) {
            if (v === undefined || v[p[i]] === undefined)
                return fallback;
            v = v[p[i]];
        }
        return typeof v === "string" ? v : fallback;
    }
    function sectionTitle(id) {
        var keys = {
            "interfaces-routes": "section.interfaces-routes",
            rules: "section.rules",
            diagnostics: "section.diagnostics",
            logs: "section.logs",
            settings: "section.settings",
            "conn-trace": "diag.conn-trace.title",
            "outage-blocks": "diag.outage-blocks.title",
            cache: "diag.cache.title"
        };
        return tr(keys[id] || id, id);
    }
    ProductTheme.ThemeTokens {
        id: tokens
        themeMode: testSettings.mode
        fontScalePercent: testSettings.scale
    }
    Rectangle {
        anchors.fill: parent
        color: tokens.colorWindow
    }
    RowLayout {
        anchors.fill: parent
        anchors.margins: 12
        spacing: 12
        Product.NavigationSidebar {
            id: sidebar
            root: canvas
            font: canvas.font
            settingsNavExpanded: true
        }
        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: tokens.colorBase
            Label {
                anchors.centerIn: parent
                text: canvas.section + " / " + canvas.settingsCategory
                color: canvas.textColor
                font: canvas.font
            }
        }
    }
    function descendants(item, predicate, out) {
        if (predicate(item))
            out.push(item);
        for (var i = 0; i < item.children.length; i++)
            descendants(item.children[i], predicate, out);
    }
    function subButtons() {
        var out = [];
        descendants(sidebar, function (i) {
            return i.visible && i.sectionId !== undefined && i.shell !== undefined && i.contentItem !== undefined;
        }, out);
        return out;
    }
    function textChild(button) {
        var list = [];
        descendants(button.contentItem, function (i) {
            return i.text !== undefined && i.text === button.text;
        }, list);
        return list.length ? list[0] : null;
    }
    TestCase {
        name: "EntireNavigationRail"
        when: windowShown
        function initTestCase() {
            wait(600);
        }
        function capture(name) {
            var image = grabImage(canvas);
            image.save(testSettings.output + "-" + name + ".png");
            console.log("CAPTURE", testSettings.output + "-" + name + ".png");
        }
        function test_01_submenu_geometry() {
            sidebar.settingsNavExpanded = true;
            sidebar.diagnosticsNavExpanded = false;
            wait(250);
            capture("settings");
            var buttons = canvas.subButtons();
            verify(buttons.length >= 8, "settings submenu exists");
            var failures = [];
            for (var i = 0; i < buttons.length; i++) {
                var b = buttons[i], label = canvas.textChild(b), point = b.mapToItem(canvas, 0, 0);
                console.log("GEOMETRY", b.text, "rect", point.x, point.y, b.width, b.height, "implicit", b.implicitWidth, b.implicitHeight, "label", label ? label.width : -1, label ? label.height : -1);
                if (b.width < 40 || !label || label.width < 20)
                    failures.push(b.text + " clickable width=" + b.width + " label width=" + (label ? label.width : -1));
            }
            verify(failures.length === 0, failures.join("; "));
        }
        function test_02_real_mouse_navigates_settings() {
            canvas.settingsCategory = "routing";
            sidebar.settingsNavExpanded = true;
            wait(150);
            var buttons = canvas.subButtons(), target = null;
            for (var i = 0; i < buttons.length; i++)
                if (buttons[i].text === canvas.tr("settings.category.application", "Application"))
                    target = buttons[i];
            verify(target !== null, "application submenu is present");
            var p = target.mapToItem(canvas, Math.max(30, target.width / 2), target.height / 2);
            console.log("REAL_MOUSE", p.x, p.y, "buttonwidth", target.width);
            mouseClick(canvas, p.x, p.y, Qt.LeftButton);
            wait(80);
            compare(canvas.settingsCategory, "application", "clicking the visible application entry must navigate");
            canvas.settingsCategory = "routing";
            target.forceActiveFocus();
            keyClick(Qt.Key_Space);
            wait(80);
            compare(canvas.settingsCategory, "application", "keyboard activation keeps the same destination");
        }
        function test_03_diagnostics_geometry() {
            sidebar.settingsNavExpanded = false;
            sidebar.diagnosticsNavExpanded = true;
            wait(200);
            capture("diagnostics");
            var buttons = canvas.subButtons(), target = null;
            for (var i = 0; i < buttons.length; i++)
                if (buttons[i].sectionId === "outage-blocks")
                    target = buttons[i];
            verify(target !== null);
            var label = canvas.textChild(target);
            console.log("DIAGNOSTICS", target.text, "button", target.width, target.height, "label", label ? label.width : -1, label ? label.implicitWidth : -1);
            verify(target.width > 40 && label && label.width > 20, "long diagnostic entry retains an actual clickable rectangle and readable label");
        }
        function reveal(button) {
            var ancestor = button.parent;
            while (ancestor) {
                if (ancestor.contentY !== undefined && ancestor.contentHeight !== undefined) {
                    var point = button.mapToItem(ancestor.contentItem, 0, 0);
                    ancestor.contentY = Math.max(0, Math.min(point.y - 20, ancestor.contentHeight - ancestor.height));
                    wait(80);
                    return;
                }
                ancestor = ancestor.parent;
            }
        }
        function activate(button, section, category) {
            verify(button.width > 40 && button.height > 20, "entry has a hit rectangle");
            reveal(button);
            canvas.section = "logs";
            canvas.settingsCategory = "none";
            wait(30);
            var point = button.mapToItem(canvas, button.width / 2, button.height / 2);
            verify(point.y > 0 && point.y < canvas.height, "scrolled entry is inside the viewport");
            mouseClick(canvas, point.x, point.y, Qt.LeftButton);
            wait(50);
            compare(canvas.section, section, "mouse activates the visible entry");
            if (category)
                compare(canvas.settingsCategory, category);
            canvas.section = "logs";
            canvas.settingsCategory = "none";
            button.forceActiveFocus();
            keyClick(Qt.Key_Space);
            wait(50);
            compare(canvas.section, section, "Space activates the focused entry");
            if (category)
                compare(canvas.settingsCategory, category);
        }
        function test_04_every_settings_entry_accepts_mouse_and_space_after_scrolling() {
            sidebar.settingsNavExpanded = true;
            sidebar.diagnosticsNavExpanded = false;
            wait(150);
            var buttons = canvas.subButtons();
            var ids = ["application", "notifications", "diagnostics", "traffic", "routing", "browser-extension", "service", "presets", "experimental", "updates"];
            compare(buttons.length, ids.length);
            for (var i = 0; i < buttons.length; i++)
                activate(buttons[i], "settings", ids[i]);
            capture("settings-scrolled");
        }
        function test_05_rules_badge_and_diagnostics_accept_real_input() {
            sidebar.settingsNavExpanded = false;
            sidebar.rulesNavExpanded = true;
            sidebar.diagnosticsNavExpanded = false;
            wait(150);
            var buttons = canvas.subButtons(), badge = null;
            for (var i = 0; i < buttons.length; i++) {
                if (buttons[i].sectionId === "rule-suggestions")
                    badge = buttons[i];
                activate(buttons[i], buttons[i].sectionId, "");
            }
            verify(badge !== null);
            compare(badge.badge, 2);
            var count = [];
            canvas.descendants(badge.contentItem, function (item) {
                return item.visible && item.text === "2";
            }, count);
            verify(count.length === 1 && count[0].width > 0, "pending badge is visible beside a readable label");
            var label = canvas.textChild(badge);
            verify(label.width > 20 && label.x + label.width <= count[0].x + 1, "badge and label do not overlap");
            sidebar.rulesNavExpanded = false;
            sidebar.diagnosticsNavExpanded = true;
            wait(150);
            buttons = canvas.subButtons();
            compare(buttons.length, 3);
            for (i = 0; i < buttons.length; i++)
                activate(buttons[i], buttons[i].sectionId, "");
        }
        function test_06_search_finds_and_opens_a_section() {
            canvas.context = { windowTitle: "NetRuleRouter", searchCatalog: [{
                id: "section.rules", kind: "section", requires: [], surfaces: ["gui", "tui"],
                title_key: "section.rules", title_fallback: "Rules", path_key: "", path_fallback: "",
                description_key: "", description_fallback: "", aliases_key: "", aliases_fallback: ""
            }] };
            canvas.uiRevision++;
            var fields = [];
            canvas.descendants(sidebar, function (item) {
                return item.placeholderText === canvas.tr("navigation-search.placeholder", "Search and navigate…");
            }, fields);
            compare(fields.length, 1, "the navigation search field is available");
            canvas.section = "settings";
            fields[0].forceActiveFocus();
            fields[0].text = canvas.tr("section.rules", "Rules");
            wait(100);
            compare(sidebar.searchMatches().length, 1, "the translated section is found");
            keyClick(Qt.Key_Return);
            wait(100);
            compare(canvas.section, "rules", "Enter opens the matching section");
        }

        function test_legacy_mode_search_explains_why_it_cannot_be_opened() {
            canvas.context = { windowTitle: "NetRuleRouter", searchCatalog: [{
                id: "setting.settings.experimental.allow-mode-a.label", kind: "setting",
                gui_category: "experimental", gui_when: ["notImplemented"], requires: [], surfaces: ["gui"],
                title_key: "settings.experimental.allow-mode-a.label", title_fallback: "Allow the legacy routing method",
                path_key: "", path_fallback: "", description_key: "", description_fallback: "",
                aliases_key: "", aliases_fallback: ""
            }] };
            canvas.uiRevision++;
            var entry = sidebar.searchEntries()[0];
            verify(entry !== undefined);
            verify(!entry.available, "the legacy method remains disabled");
            compare(entry.unavailableReason, canvas.tr("settings.experimental.in-development", "In development"));
            var oldSection = canvas.section;
            sidebar.activateSearchResult(entry);
            compare(canvas.section, oldSection, "choosing it must not switch or enable the method");
            compare(canvas.statusLine, canvas.tr("settings.experimental.in-development", "In development"));
        }

        function test_search_opens_result_with_native_sequence_requirements_by_mouse() {
            if (typeof nrrNativeContext === "undefined") {
                skip("requires the Qt native-context test runner");
                return;
            }
            canvas.context = { windowTitle: "NetRuleRouter", searchCatalog: [{
                id: "section.rules", kind: "section", requires: nrrNativeContext.requires,
                surfaces: nrrNativeContext.surfaces, title_key: "section.rules", title_fallback: "Rules",
                path_key: "", path_fallback: "", description_key: "", description_fallback: "",
                aliases_key: "", aliases_fallback: ""
            }] };
            canvas.uiRevision++;
            canvas.section = "settings";
            var fields = [];
            canvas.descendants(sidebar, function(item) {
                return item.placeholderText === canvas.tr("navigation-search.placeholder", "Search and navigate…");
            }, fields);
            compare(fields.length, 1);
            fields[0].forceActiveFocus();
            fields[0].text = canvas.tr("section.rules", "Rules");
            tryCompare(sidebar, "searchOpen", true);
            compare(sidebar.searchMatches().length, 1);
            verify(sidebar.searchMatches()[0].available, "a native empty sequence must not disable the result");
            verify(!SearchNavigation.supportsRequirements(undefined, {}), "missing requirements remain unavailable");
            verify(!SearchNavigation.supportsRequirements({ length: 0 }, {}), "an object pretending to be a list remains unavailable");
            verify(!SearchNavigation.supportsRequirements(nrrNativeContext.requiresKill, { killSwitch: false }),
                   "a native capability requirement must still be enforced");
            verify(SearchNavigation.supportsRequirements(nrrNativeContext.requiresKill, { killSwitch: true }),
                   "a native capability requirement is available when confirmed");
            var buttons = [];
            canvas.descendants(canvas.Window.window.contentItem, function(item) {
                return item.visible && item.text === canvas.tr("section.rules", "Rules") && item !== fields[0];
            }, buttons);
            var result = buttons.filter(function(item) { return typeof item.clicked === "function"; });
            compare(result.length, 1, "the visible result has a hit target");
            verify(result[0].enabled);
            mouseClick(result[0], result[0].width / 2, result[0].height / 2);
            tryCompare(canvas, "section", "rules", 3000);
            canvas.section = "settings";
            canvas.context = { windowTitle: "NetRuleRouter", searchCatalog: [{
                id: "section.rules", kind: "section", requires: nrrNativeContext.requiresKill,
                surfaces: nrrNativeContext.surfaces, title_key: "section.rules", title_fallback: "Rules",
                path_key: "", path_fallback: "", description_key: "", description_fallback: "",
                aliases_key: "", aliases_fallback: ""
            }] };
            canvas.platformProfile = { supports: { killSwitch: true } };
            fields[0].forceActiveFocus();
            fields[0].text = canvas.tr("section.rules", "Rules");
            tryCompare(sidebar, "searchOpen", true);
            keyClick(Qt.Key_Return);
            tryCompare(canvas, "section", "rules", 3000);
        }

        function test_search_finds_custom_connection_name_in_a_setting() {
            canvas.context = { windowTitle: "NetRuleRouter", searchCatalog: testSettings.searchCatalog };
            canvas.prefs.routePrimaryLabel = "Home{secondary}";
            canvas.prefs.routeSecondaryLabel = "VPN{name}";
            var matches = sidebar.searchEntries().filter(function(entry) {
                return entry.id === "setting.settings.routing.kill-switch.allow-dns-label";
            });
            compare(matches.length, 1);
            var expected = canvas.tr("tui.settings.custom-allow-dns", "")
                .replace("{primary}", "Home{secondary}");
            compare(matches[0].title, expected, "GUI and TUI render the same localized title");
            var fields = [];
            canvas.descendants(sidebar, function(item) {
                return item.placeholderText === canvas.tr("navigation-search.placeholder", "Search and navigate…");
            }, fields);
            compare(fields.length, 1);
            fields[0].text = "Home{secondary}";
            wait(100);
            verify(sidebar.searchMatches().some(function(entry) { return entry.id === matches[0].id; }),
                   "the displayed custom name is searchable");
            fields[0].text = "";
            canvas.prefs.routePrimaryLabel = "";
            canvas.prefs.routeSecondaryLabel = "";
        }

        function test_search_escape_returns_focus_to_the_previous_control() {
            var previous = Qt.createQmlObject('import QtQuick; import QtQuick.Controls; TextField { width: 120; height: 30 }', canvas);
            previous.forceActiveFocus();
            verify(previous.activeFocus);
            keyClick(Qt.Key_K, Qt.ControlModifier);
            var fields = [];
            descendants(sidebar, function(item) { return typeof item.placeholderText === "string"; }, fields);
            compare(fields.length, 1);
            tryVerify(function() { return fields[0].activeFocus; }, 3000);
            keyClick(Qt.Key_Escape);
            tryVerify(function() { return previous.activeFocus; }, 3000,
                      "Escape returns focus to the control used before search");
            previous.destroy();
        }

        function test_search_escape_after_mouse_click_returns_focus() {
            sidebar.searchPreviousFocus = null;
            var previous = Qt.createQmlObject('import QtQuick; import QtQuick.Controls; TextField { width: 120; height: 30 }', canvas);
            previous.forceActiveFocus();
            verify(previous.activeFocus);
            var fields = [];
            descendants(sidebar, function(item) { return typeof item.placeholderText === "string"; }, fields);
            compare(fields.length, 1);
            mouseClick(fields[0], fields[0].width / 2, fields[0].height / 2);
            tryVerify(function() { return fields[0].activeFocus; }, 3000);
            keyClick(Qt.Key_Escape);
            tryVerify(function() { return previous.activeFocus; }, 3000,
                      "Escape returns focus after opening search with the mouse");
            previous.destroy();
        }
        function test_07_every_catalog_destination_has_a_gui_handler() {
            canvas.context = { windowTitle: "NetRuleRouter", searchCatalog: testSettings.searchCatalog };
            canvas.uiRevision++;
            var entries = sidebar.searchEntries();
            compare(entries.length, testSettings.searchCatalog.filter(function(e) { return e.surfaces.indexOf("gui") >= 0 }).length);
            var destinations = {
                "section.interfaces": "interfaces-routes", "section.rules": "rules",
                "section.diagnostics": "diagnostics", "section.logs": "logs",
                "section.settings": "settings", "setting.leak-protection": "settings",
                "section.trace": "conn-trace", "section.outage-blocks": "outage-blocks",
                "section.cache": "cache", "section.suggestions": "rule-suggestions",
                "section.overlaps": "rule-overlaps",
                "section.app-groups": "interfaces-routes",
                "section.virtual-machines": "rule-virtual-machines",
                "action.check-rules-sync": "none",
                "action.about": "none", "action.project-information": "none", "action.licenses": "none",
                "action.license-eula": "none", "action.license-third-party": "none", "action.emergency-reset-script": "none",
                "action.documentation": "none", "action.check-updates": "none",
                "action.load-rules": "none", "action.export-settings": "none",
                "action.safe-rollback": "none", "action.export-rules": "rules",
                "action.check-service": "diagnostics",
                "action.open-logs-folder": "none", "action.open-community": "none",
                "action.open-notification-center": "none",
                "setting.language": "settings",
                "action.refresh-connections": "interfaces-routes", "action.check-site": "diagnostics",
                "action.add-rule": "rules"
            };
            for (var i = 0; i < entries.length; i++) {
                var entry = entries[i];
                var expected = destinations[entry.id] || (entry.gui_category ? "settings" : entry.gui_section);
                verify(expected !== undefined, "unhandled GUI destination: " + entry.id);
                canvas.section = "none";
                canvas.settingsFocusRequest = { id: "", serial: 0 };
                canvas.refreshed = 0;
                canvas.ruleDialogOpened = false;
                canvas.notificationsController.pendingSiteCheckFocus = false;
                // The documentation entry opens the real external URL; its
                // route is checked by the pure catalogue test instead.
                if (entry.id === "action.documentation" || entry.id === "action.open-community") continue;
                sidebar.activateSearchResult(entry);
                if (!entry.available) {
                    compare(canvas.section, "none", "unavailable setting must not navigate: " + entry.id);
                    continue;
                }
                compare(canvas.section, expected, entry.id);
                if (entry.gui_category) {
                    compare(canvas.settingsCategory, entry.gui_category, entry.id);
                    if (entry.kind !== "section") compare(canvas.settingsFocusRequest.id, entry.id);
                }
                if (entry.id === "setting.leak-protection")
                    compare(canvas.settingsFocusRequest.id, "leak-protection");
                if (entry.id === "setting.language")
                    compare(canvas.settingsFocusRequest.id, "language");
                if (entry.id === "action.refresh-connections") compare(canvas.refreshed, 1);
                if (entry.id === "action.check-site") verify(canvas.notificationsController.pendingSiteCheckFocus);
                if (entry.id === "action.add-rule") {
                    verify(canvas.ruleDialogOpened);
                    compare(canvas.editingRule, -1);
                }
            }
        }
        function test_08_search_rechecks_capability_before_opening() {
            canvas.context = { windowTitle: "NetRuleRouter", searchCatalog: testSettings.searchCatalog };
            canvas.platformProfile = { supports: { killSwitch: true } };
            canvas.uiRevision++;
            var entries = sidebar.searchEntries();
            var target = null;
            for (var i = 0; i < entries.length; i++)
                if (entries[i].id === "setting.leak-protection") target = entries[i];
            verify(target !== null, "leak protection is indexed");
            canvas.section = "none";
            canvas.statusLine = "";
            canvas.platformProfile = { supports: { killSwitch: false } };
            sidebar.activateSearchResult(target);
            compare(canvas.section, "none", "a stale result must not open an unavailable setting");
            compare(canvas.statusLine, canvas.tr("navigation-search.unavailable", "Unavailable on this platform"));
            canvas.platformProfile = { supports: { killSwitch: true } };
        }
        function test_09_unknown_destination_is_not_offered() {
            var unknown = {
                id: "setting.unhandled", kind: "setting", requires: [], surfaces: ["gui"],
                title_key: "test.unhandled", title_fallback: "Unreachable option", path_key: "", path_fallback: "",
                description_key: "", description_fallback: "", aliases_key: "", aliases_fallback: ""
            };
            canvas.context = { windowTitle: "NetRuleRouter", searchCatalog: testSettings.searchCatalog.concat([unknown]) };
            var entries = sidebar.searchEntries();
            verify(!entries.some(function(entry) { return entry.id === unknown.id; }),
                   "a destination without a GUI handler must not be presented as actionable");
        }
    }
}
