import QtQuick
import QtTest
import "../../../qml/components" as Product
import "../../../qml/theme" as ProductTheme

Item {
    id: fixture
    width: 1000
    height: 650

    property string copiedText: ""
    property int copyCount: 0
    property int chromeSettingsCount: 0
    property bool chromeSettingsSupported: true
    property string openedCategory: ""
    property alias uiTheme: tokens
    readonly property color textColor: tokens.colorText
    readonly property color mutedTextColor: tokens.colorTextMuted
    property alias dnsCompatibilityController: controller

    function tr(key, fallback) {
        return key === "settings.routing.dns-compatibility.issue" ? fallback : key;
    }
    function supports(capability) { return capability === "openChromeSettings" && chromeSettingsSupported; }
    function _routingBackendConnected() { return true; }
    function openSettingsCategory(category) { openedCategory = category; }
    function copyToClipboard(text) {
        copiedText = text;
        copyCount++;
    }
    function openChromeDnsSettings() { chromeSettingsCount++; }

    ProductTheme.ThemeTokens { id: tokens }

    QtObject {
        id: controller
        property bool busy: false
        property var state: ({
            status: "limited",
            "available-actions": ["browser-instructions"],
            "browser-settings": [{ browser: "chrome", url: "file:///unexpected.exe" }]
        })
    }

    Product.DnsCompatibilityCard {
        id: card
        width: fixture.width
        root: fixture
    }

    TestCase {
        name: "DnsCompatibilityCard"
        when: windowShown

        function findVisibleByText(item, text) {
            if (item.visible && item.text === text)
                return item;
            const children = item.children || [];
            for (let i = 0; i < children.length; ++i) {
                const match = findVisibleByText(children[i], text);
                if (match)
                    return match;
            }
            return null;
        }

        function copyAction() {
            return findVisibleByText(card,
                "settings.routing.dns-compatibility.copy-chrome-address");
        }

        function init() {
            card.compact = false;
            card.helpShown = false;
            controller.state = {
                status: "limited",
                "available-actions": ["browser-instructions"],
                "browser-settings": [{ browser: "chrome", url: "file:///unexpected.exe" }]
            };
            fixture.copiedText = "";
            fixture.copyCount = 0;
            fixture.chromeSettingsCount = 0;
            fixture.chromeSettingsSupported = true;
            fixture.openedCategory = "";
        }

        function test_unsupported_platform_keeps_copy_without_open_action() {
            fixture.chromeSettingsSupported = false;
            card.helpShown = true;
            verify(copyAction() !== null);
            compare(findVisibleByText(card,
                "settings.routing.dns-compatibility.open-chrome-settings"), null);
        }

        function test_revealed_help_opens_chrome_settings_without_parameters() {
            const help = findVisibleByText(card,
                "settings.routing.dns-compatibility.browser-help");
            verify(help !== null);
            const collapsedHeight = card.height;
            mouseClick(help);
            const open = findVisibleByText(card,
                "settings.routing.dns-compatibility.open-chrome-settings");
            verify(open !== null);
            tryVerify(function() {
                return card.height > collapsedHeight
                    && open.mapToItem(card, 0, open.height / 2).y > collapsedHeight;
            });
            mouseClick(open);
            compare(fixture.chromeSettingsCount, 1);
            compare(fixture.copyCount, 0);
        }

        function test_revealed_help_copies_the_fixed_chrome_settings_address() {
            compare(copyAction(), null);
            const help = findVisibleByText(card,
                "settings.routing.dns-compatibility.browser-help");
            verify(help !== null);
            mouseClick(help);
            tryVerify(function() { return copyAction() !== null; });
            mouseClick(copyAction());
            compare(fixture.copiedText, "chrome://settings/security");
            compare(fixture.copyCount, 1);
            mouseClick(help);
            compare(copyAction(), null);
        }

        function test_compact_banner_offers_routing_settings_without_the_copy_action() {
            card.compact = true;
            card.helpShown = true;
            verify(card.visible);
            compare(copyAction(), null);
            const settings = findVisibleByText(card, "action.open-settings");
            verify(settings !== null);
            mouseClick(settings);
            compare(fixture.openedCategory, "routing");
            compare(fixture.copyCount, 0);
        }

        function test_compact_banner_links_the_block_to_the_affected_browser() {
            card.compact = true;
            controller.state = {
                status: "limited",
                issues: [
                    { program: "first.exe", reason: "resolver-contact", evidence: "suspected" },
                    { program: "blocked.exe", reason: "our-dns-block", evidence: "confirmed",
                      attempts: 1, "first-seen-ms": 1, "last-seen-ms": 1 }
                ],
                resolver: { listener: "ready", redirect: "ready", upstream: "ready",
                            "system-path": "reachable" }
            };
            const evidence = findChild(card, "dns-compatibility-issue");
            verify(evidence !== null && evidence.visible);
            verify(evidence.text.includes("blocked.exe"));
            verify(evidence.text.includes("reason.our-dns-block"));
            verify(!evidence.text.includes("first.exe"));
            compare(findVisibleByText(card, "settings.routing.dns-compatibility.status.verified"), null);
        }
    }
}
