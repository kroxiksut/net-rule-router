import QtQuick
import QtTest
import "../../../qml/components" as Product
import "../../../qml/theme" as ProductTheme

Item {
    id: fixture
    width: 900
    height: 650
    property alias uiTheme: tokens
    property alias rulesModel: rules
    readonly property color textColor: tokens.colorText
    readonly property color mutedTextColor: tokens.colorTextMuted
    property int uiRevision: 0
    signal rulesModelEdited()
    property bool ruleEditsLocked: false
    property bool rulesNotAppliedToService: false
    property int reviewCount: 0
    property var rpc: null
    property var platformProfile: ({ os: "windows" })

    function tr(key, fallback) { return fallback }
    function routeLabel(route) { return route === "primary" ? "Main" : "Additional" }
    function applyRulesToService() { ++reviewCount }
    function addRuleDrafts(drafts) {
        for (const draft of drafts)
            rules.append({ ruleType: draft["rule-type"], matchValue: draft.value,
                targetRoute: draft.route, enabled: true, verify: false, comment: draft.comment })
        rulesModelEdited()
        rulesNotAppliedToService = true
    }

    ProductTheme.ThemeTokens { id: tokens }
    ListModel { id: rules }
    Component {
        id: helperComponent
        Product.VpnGatewayHelper { root: fixture; width: fixture.width }
    }

    TestCase {
        name: "VpnGatewayHelper"
        when: windowShown

        function find(root, property, value) {
            if (root.visible && root[property] === value)
                return root
            for (const child of root.children || []) {
                const match = find(child, property, value)
                if (match) return match
            }
            return null
        }

        function init() {
            rules.clear()
            fixture.rulesNotAppliedToService = false
            fixture.reviewCount = 0
        }

        function test_reopening_shows_legacy_gateway_and_prevents_a_conflicting_channel() {
            rules.append({ ruleType: "exact-ip", matchValue: "192.168.56.21",
                targetRoute: "primary", enabled: true, verify: false, comment: "Шлюз VPN: corpvpn.exe" })
            const helper = createTemporaryObject(helperComponent, fixture)
            verify(find(helper, "text", "corpvpn.exe · 192.168.56.21 → Main"))
            helper._chooseProgram("corpvpn.exe")
            compare(helper._route, "primary")
            const input = find(helper, "placeholderText", "Or type the gateway address or name")
            verify(input)
            input.text = "192.168.56.21"
            compare(find(helper, "text", "Add rules").enabled, false)
            helper._chooseProgram("second.exe")
            compare(helper._route, "secondary")
            compare(input.text, "")
            input.text = "192.168.56.21"
            verify(find(helper, "text", "192.168.56.21 · Edit the existing rule on the Rules screen to change this gateway."))
            helper.addRules()
            compare(rules.count, 1)
            compare(fixture.reviewCount, 0)
        }

        function test_adding_a_local_gateway_exposes_review_and_never_applies_implicitly() {
            const helper = createTemporaryObject(helperComponent, fixture)
            helper._chooseProgram("corpvpn.exe")
            const input = find(helper, "placeholderText", "Or type the gateway address or name")
            verify(input)
            input.text = "192.168.56.21"
            helper.addRules()
            compare(rules.count, 1)
            compare(fixture.reviewCount, 0)
            const apply = find(helper, "text", "Apply…")
            verify(apply)
            mouseClick(apply)
            compare(fixture.reviewCount, 1)
            fixture.rulesNotAppliedToService = false
            compare(find(helper, "text", "Apply…"), null)
            verify(find(helper, "text", "corpvpn.exe · 192.168.56.21 → Additional"))
        }
    }
}
