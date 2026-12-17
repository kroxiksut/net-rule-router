import QtQuick
import QtTest
import "../../../qml/components" as Product
import "../../../qml/theme" as ProductTheme

Item {
    id: fixture
    width: 800
    height: 300
    property alias uiTheme: tokens
    property bool fakeIpAdviceValid: true
    property bool fakeIpAdviceConnected: true
    property var routingState: ({ fakeIpAdvice: "unsupported" })
    property var prefs: ({ tooltipsEnabled: false })
    function tr(key, fallback) { return fallback; }
    function routingStatusKey() { return "active"; }
    function routingReadinessDetail() { return "Service: healthy"; }
    function fakeIpFailureText() { return ""; }
    function enforcementDownDetail() { return ""; }
    ProductTheme.ThemeTokens { id: tokens }
    Product.RoutingStatusChip { id: chip; root: fixture }

    TestCase {
        name: "FakeIpChip"
        when: windowShown
        function init() { fixture.fakeIpAdviceValid = true; }
        function test_uncertain_shared_ip_is_not_a_blanket_success() {
            verify(chip.labelText !== "Rules are working", chip.labelText);
        }
        function test_waiting_for_a_snapshot_is_not_a_blanket_success() {
            fixture.fakeIpAdviceValid = false;
            verify(chip.labelText !== "Rules are working", chip.labelText);
            compare(chip.labelText, "Routing status not confirmed");
            verify(!chip.fullDetailText.includes("Service: healthy"), chip.fullDetailText);
        }
    }
}
