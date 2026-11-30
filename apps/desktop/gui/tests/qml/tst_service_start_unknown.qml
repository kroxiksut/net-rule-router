import QtQuick
import QtQuick.Controls
import QtTest
import "../../../qml" as Product

Item {
    id: fixture
    width: 1180
    height: 760
    property var testSettings: ({})
    property var nrrLaunchContext: ({
        windowTitle: "NetRuleRouter",
        preferences: { firstRunCompleted: true, acceptedEulaVersion: 1,
                       themeMode: testSettings.mode, fontScalePercent: testSettings.scale },
        backendStatus: { kind: "service-not-installed" },
        backendServiceBacked: false,
        searchCatalog: testSettings.searchCatalog
    })

    QtObject {
        id: nrrServiceController
        property int status: 4
        property bool busy: false
        property string startMode: ""
        signal operationCompleted(string operation, bool success, string errorMessage, string errorCode)
        signal uacDeclined(string operation)
        function refreshStatus() {}
        function refreshStartMode() {}
    }
    Component { id: mainComponent; Product.Main { visible: true } }

    TestCase {
        name: "ServiceStartModeUnknown"
        when: windowShown
        property var app

        function findItem(item, predicate) {
            if (!item) return null;
            if (predicate(item)) return item;
            var children = item.children || [];
            for (var i = 0; i < children.length; ++i) {
                var found = findItem(children[i], predicate);
                if (found) return found;
            }
            return null;
        }
        function init() {
            nrrServiceController.startMode = "";
            app = mainComponent.createObject(fixture);
            verify(app !== null);
            app.section = "settings";
            app.settingsCategory = "service";
        }
        function cleanup() { if (app) app.destroy(); }

        function test_an_unreadable_start_mode_is_not_claimed_to_start_with_the_system() {
            var radio = null;
            tryVerify(function() {
                radio = findItem(app.contentItem, function(item) {
                    return item.searchTargetId === "setting.settings.service.start-mode.heading";
                });
                return radio && radio.visible;
            }, 10000, "the service start mode is visible");
            verify(!radio.checked, "an unknown mode must not be shown as automatic startup");
            var note = findItem(radio.parent, function(item) {
                return item.visible && item.text === app.tr("settings.service.status.unknown", "Unknown");
            });
            verify(note !== null, "the user can see that the mode could not be read");
            nrrServiceController.startMode = "with-windows";
            tryVerify(function() { return radio.checked; }, 3000, "a confirmed automatic mode is selected");
            nrrServiceController.startMode = "";
            tryVerify(function() { return !radio.checked; }, 3000, "a later failed refresh clears the selection");
        }
    }
}
