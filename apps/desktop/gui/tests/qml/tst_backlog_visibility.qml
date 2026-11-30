import QtQuick
import QtTest
import "../../../qml/components" as Product
import "../../../qml/theme" as ProductTheme

Item {
    id: fixture
    width: 900
    height: 700
    property var activeNotifications: []
    property bool active: true
    property alias uiTheme: theme
    property color textColor: "black"
    property color mutedTextColor: "gray"
    property var prefs: ({tooltipsEnabled: false})
    property var seen: []
    property var dismissed: []
    property alias notificationsController: controller
    ProductTheme.ThemeTokens { id: theme }
    QtObject {
        id: controller
        function dismissNotification(id) { fixture.dismissed = fixture.dismissed.concat([id]) }
    }
    function tr(key, fallback) { return fallback }
    function _onBacklogCardVisible(id) {
        if (seen.indexOf(id) < 0) seen = seen.concat([id])
    }
    Product.NotificationCenterPopup { id: popup; ownerRoot: fixture; parent: fixture }
    TestCase {
        name: "BacklogViewport"
        when: windowShown
        function findList(item) {
            if (!item) return null
            if (typeof item.contentY === "number" && typeof item.contentHeight === "number"
                    && item.model !== undefined) return item
            const children = item.children || []
            for (let i = 0; i < children.length; ++i) {
                const found = findList(children[i])
                if (found) return found
            }
            return null
        }
        function findVisibleText(item, text) {
            if (!item) return null
            if (item.visible && item.text === text) return item
            const children = item.children || []
            for (let i = 0; i < children.length; ++i) {
                const found = findVisibleText(children[i], text)
                if (found) return found
            }
            return null
        }
        function init() {
            popup.close()
            fixture.activeNotifications = []
            fixture.seen = []
            fixture.dismissed = []
            fixture.active = true
        }
        function oversizedBacklog() {
            return {id:"block-notice-backlog:29", title:"Pending blocks",
                    body:"A long blocked destination. ".repeat(100), severity:"warning"}
        }
        function test_dismiss_all_is_an_explicit_decision() {
            fixture.activeNotifications = [oversizedBacklog()]
            popup.open()
            tryVerify(function() { return popup.visible }, 5000)
            const list = findList(popup.contentItem)
            verify(list !== null)
            tryVerify(function() { return list.contentHeight > list.height }, 5000)
            compare(fixture.seen.indexOf("block-notice-backlog:29"), -1)
            const dismiss = findVisibleText(popup.contentItem, "Dismiss all")
            verify(dismiss !== null)
            mouseClick(dismiss, dismiss.width / 2, dismiss.height / 2)
            tryVerify(function() { return fixture.dismissed.indexOf("block-notice-backlog:29") >= 0 }, 3000)
            compare(fixture.seen.indexOf("block-notice-backlog:29") >= 0, true)
        }
        function test_dismiss_one_is_an_explicit_decision() {
            fixture.activeNotifications = [oversizedBacklog()]
            popup.open()
            tryVerify(function() { return popup.visible }, 5000)
            const list = findList(popup.contentItem)
            verify(list !== null)
            tryVerify(function() { return list.contentHeight > list.height }, 5000)
            list.positionViewAtEnd()
            wait(200)
            compare(fixture.seen.indexOf("block-notice-backlog:29"), -1)
            const dismiss = findVisibleText(popup.contentItem, "Dismiss")
            verify(dismiss !== null)
            dismiss.clicked()
            tryVerify(function() { return fixture.dismissed.indexOf("block-notice-backlog:29") >= 0 }, 3000)
            compare(fixture.seen.indexOf("block-notice-backlog:29") >= 0, true)
        }
        function test_visible_only_after_scroll() {
            const rows = []
            for (let i = 0; i < 12; ++i)
                rows.push({id: i === 11 ? "block-notice-backlog:29" : "notice:" + i,
                           title:"Notification " + i, body:"A sample message", severity:"warning"})
            fixture.activeNotifications = rows
            wait(100)
            compare(fixture.seen.indexOf("block-notice-backlog:29"), -1)
            popup.open()
            tryVerify(function() { return popup.visible }, 5000)
            const list = findList(popup.contentItem)
            verify(list !== null)
            tryVerify(function() { return list.contentHeight > list.height }, 5000)
            wait(200)
            compare(fixture.seen.indexOf("block-notice-backlog:29"), -1)
            fixture.active = false
            list.positionViewAtEnd()
            wait(200)
            compare(fixture.seen.indexOf("block-notice-backlog:29"), -1)
            fixture.active = true
            tryVerify(function() { return fixture.seen.indexOf("block-notice-backlog:29") >= 0 }, 5000)
            popup.close()
        }
    }
}
