import QtQuick
import QtQuick.Controls
import QtTest
import "../../../qml" as Product

Item {
    id: fixture
    width: 1180
    height: 760
    property var nrrLaunchContext: ({
        windowTitle: "NetRuleRouter",
        preferences: { firstRunCompleted: true, acceptedEulaVersion: 1 },
        backendStatus: { kind: "connected" },
        backendServiceBacked: true
    })
    property QtObject nrrNativeBridge: QtObject {
        property int snapshotCount: 0
        function rpcRetentionSettingsGet() { return ""; }
        function rpcSnapshotInitialGet() { return "snapshot-" + (++snapshotCount); }
    }
    Component { id: mainComponent; Product.Main { visible: true } }

    TestCase {
        name: "FakeIpAdvice"
        when: windowShown
        property var app

        function init() {
            app = mainComponent.createObject(fixture);
            verify(app !== null);
            app.backendServiceBacked = true;
            app.backendStatus = { kind: "connected" };
        }
        function cleanup() { if (app) app.destroy(); }

        function test_reconnect_hides_the_previous_reading() {
            const serial = app.beginFakeIpAdviceRead();
            app.acceptFakeIpAdviceRead(serial, true, 1, true, false, false);
            const banner = findChild(app.contentItem, "fakeIpAdviceBanner");
            verify(banner !== null);
            tryVerify(function() { return banner.visible; });
            app.backendStatus = { kind: "disconnected" };
            app.backendStatus = { kind: "connected" };
            verify(!banner.visible, "old advice must not reappear before a fresh snapshot");
        }

        function test_dismissed_reason_does_not_repeat_in_this_session() {
            let serial = app.beginFakeIpAdviceRead();
            app.acceptFakeIpAdviceRead(serial, true, 1, true, false, false);
            const banner = findChild(app.contentItem, "fakeIpAdviceBanner");
            const dismiss = findChild(banner, "fakeIpAdviceDismiss");
            tryVerify(function() { return banner.visible; });
            dismiss.clicked();
            verify(!banner.visible);
            serial = app.beginFakeIpAdviceRead();
            app.acceptFakeIpAdviceRead(serial, true, 1, true, true, false);
            tryVerify(function() { return banner.visible; });
            dismiss.clicked();
            verify(!banner.visible);
            serial = app.beginFakeIpAdviceRead();
            app.acceptFakeIpAdviceRead(serial, true, 1, true, false, false);
            verify(!banner.visible, "a previously dismissed reason must remain dismissed");
        }

        function test_late_old_snapshot_does_not_replace_the_new_one() {
            const older = app.beginFakeIpAdviceRead();
            const newer = app.beginFakeIpAdviceRead();
            app.acceptFakeIpAdviceRead(newer, true, 1, true, true, true);
            app.acceptFakeIpAdviceRead(older, true, 1, true, false, false);
            compare(app.routingState.fakeIpAdvice, "none");
        }
        function test_old_fake_ip_failure_is_hidden_after_disconnect() {
            const serial = app.beginFakeIpAdviceRead();
            app.acceptFakeIpAdviceRead(serial, true, 1, true, true, false);
            app.updateRoutingState({ fakeIpFailure: { code: "old-test-failure" } });
            verify(app.fakeIpFailureText() !== "");
            app.backendStatus = { kind: "disconnected" };
            app.backendStatus = { kind: "connected" };
            compare(app.fakeIpFailureText(), "");
        }
        function test_late_snapshot_does_not_restore_an_old_failure() {
            app.refreshUnenforcedAppRules();
            const older = "snapshot-" + nrrNativeBridge.snapshotCount;
            app.refreshUnenforcedAppRules();
            const newer = "snapshot-" + nrrNativeBridge.snapshotCount;
            const healthy = { "route-policy": { secondary: {} },
                "active-secondary-rule-count": 1,
                health: { "fake-ip-datapath": { desired: true, running: true } } };
            const failed = { "route-policy": { secondary: {} },
                "active-secondary-rule-count": 1,
                health: { "fake-ip-datapath": { desired: true, running: false,
                    "last-failure": { code: "old-test-failure" } } } };
            app.rpc.handleRpcResponse(newer, true, healthy, "", "");
            verify(app.fakeIpAdviceValid);
            compare(app.fakeIpFailureText(), "");
            app.rpc.handleRpcResponse(older, true, failed, "", "");
            compare(app.fakeIpFailureText(), "", "late failure must not overwrite the latest result");
        }
        function test_late_snapshot_does_not_restore_old_readiness() {
            app.refreshUnenforcedAppRules();
            const older = "snapshot-" + nrrNativeBridge.snapshotCount;
            app.refreshUnenforcedAppRules();
            const newer = "snapshot-" + nrrNativeBridge.snapshotCount;
            const ready = { "route-policy": { primary: {}, secondary: {} },
                "active-rule-count": 2, "active-secondary-rule-count": 1,
                health: { "worst-severity": "ok", "fake-ip-datapath": { desired: true, running: true } } };
            const stale = { "route-policy": { primary: {} },
                "active-rule-count": 8, "active-secondary-rule-count": 0,
                "enforcement-status": [{ role: "secondary", status: "adapter-gone" }],
                health: { "worst-severity": "degraded", "fake-ip-datapath": { desired: false, running: false } } };
            app.rpc.handleRpcResponse(newer, true, ready, "", "");
            verify(app.fakeIpAdviceValid);
            compare(app.routingState.routingReadiness.service, "healthy");
            compare(app.routingState.readinessSecondaryRuleCount, 1);
            app.rpc.handleRpcResponse(older, true, stale, "", "");
            compare(app.routingState.readinessSecondaryRuleCount, 1, "old count must not replace the live count");
            compare(app.routingState.readinessSecondaryBound, true);
            compare(app.routingState.routingReadiness.service, "healthy", "old health must not reach the status tooltip");
            verify(!app.enforcementStatusByRole.secondary, "an old standing report must not change the current enforcement status");
        }
        function test_setting_refresh_invalidates_pending_read() {
            app.refreshUnenforcedAppRules();
            const older = "snapshot-" + nrrNativeBridge.snapshotCount;
            app.requestFakeIpAdviceRefresh();
            const stale = { "route-policy": { secondary: {} },
                "active-secondary-rule-count": 1,
                health: { "fake-ip-datapath": { desired: false, running: false } } };
            app.rpc.handleRpcResponse(older, true, stale, "", "");
            verify(!app.fakeIpAdviceValid, "pre-change response must not be presented as current");
        }
    }
}
