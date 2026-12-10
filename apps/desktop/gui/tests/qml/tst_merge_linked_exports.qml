import QtQuick
import QtTest
import "../../../qml/flows" as Flows
import "../../../qml" as Product
import "../../../qml/lib/rules.js" as Rules

TestCase {
    id: test
    name: "MergeLinkedExports"

    property var controller
    property var refresh
    property var exportAllowed
    property int writes
    property int dirtyBaselineCaptures
    property int driftBaselineCaptures
    property var guardResult
    property var visibleRows: []
    property var expectedRevision
    property var finishPassthroughRead
    property int writeDispatches
    property var writePayload
    property int fileVersionRecords
    property var nrrLaunchContext: ({
        windowTitle: "NetRuleRouter",
        preferences: { firstRunCompleted: true, acceptedEulaVersion: 1 },
        backendStatus: { kind: "service-not-installed" },
        backendServiceBacked: false
    })

    property QtObject nrrNativeBridge: QtObject {
        property int lists: 0
        property int commentReads: 0
        function rpcRetentionSettingsGet() { return ""; }
        function rpcRulesList() { return "list-" + (++lists); }
        function rpcSidecarCommentReadAll() { return "comments-" + (++commentReads); }
        function rpcSidecarPassthroughRead(route) { return "passthrough"; }
        function rpcUserSettingsRulesFileWrite(payload) {
            test.writeDispatches++;
            test.writePayload = payload;
            return "write";
        }
        function rpcUserSettingsRulesFileWritten(payload) {
            test.fileVersionRecords++;
            return "record";
        }
    }

    Component {
        id: writerComponent
        Flows.RulesFileWriter {
            rpc: ({
                registerRpcCallback: function(correlation, callback) {
                    if (correlation === "passthrough") test.finishPassthroughRead = callback;
                    else callback(true, {}, "");
                }
            })
        }
    }

    Component { id: controllerComponent; Flows.ReviewFlowController {} }
    Component { id: mainComponent; Product.Main { visible: true } }

    QtObject {
        id: owner
        property var pendingReviewState: ({ adminBaseline: false })
        property string rulesBaseRevision
        property bool _mergeApplyPendingWrite
        property int _rulesNavigationReadGeneration
        property int _rulesListRequest
        property int _rulesLocalEditGeneration
        property var _guardRulesResume
        property bool _guardRulesInFlight
        property double _lastRulesActivationMs
        property bool _offlineRulesPendingPush
        property bool rulesBulkLoading
        property bool bridgeAvailable: true
        property int _serviceRuleCount
        property var reviewDiffDialog: null
        property var offlineBacklogDialog: null
        property string statusLine
        property var rulesModel: ({ count: test.visibleRows.length,
            get: function(index) { return test.visibleRows[index]; } })
        property var unsavedChangesRegistry
        property var prefs: ({ lastSavedPathPrimary: "fixture.rules" })
        property var rpc: ({ longCallInFlight: false })
        function _buildRulesJsonFromModel() { return "{}"; }
        function refreshBackendStatus() {}
        function setUnsavedChanges(section, dirty) { unsavedChangesRegistry = { rules: dirty }; }
        function tr(key, fallback) { return fallback; }
        function _captureRulesDirtyBaseline() { test.dirtyBaselineCaptures++; }
        function _gcSidecarCommentOrphans() {}
        function _refreshRulesFromService(opts) {
            test.refresh = opts.onComplete;
            test.expectedRevision = opts.expectedBaseRevision;
        }
        property QtObject driftController: QtObject {
            function _driftCaptureServiceBaseline() { test.driftBaselineCaptures++; }
            function _driftRecheckNow() {}
        }
        property QtObject boundFilesController: QtObject {
            function _reconcileBoundFileDirty() {}
            function _persistBoundFilesAfterApply(stillCurrent) {
                test.writes++;
                test.exportAllowed = stillCurrent;
            }
        }
    }

    function init() {
        refresh = null;
        exportAllowed = null;
        writes = 0;
        dirtyBaselineCaptures = 0;
        driftBaselineCaptures = 0;
        guardResult = null;
        visibleRows = [{ matchValue: "example.com" }];
        expectedRevision = null;
        finishPassthroughRead = null;
        writeDispatches = 0;
        writePayload = null;
        fileVersionRecords = 0;
        owner.rulesBaseRevision = "merged";
        owner._mergeApplyPendingWrite = true;
        owner._guardRulesInFlight = false;
        owner._rulesLocalEditGeneration = 0;
        owner._rulesNavigationReadGeneration = 0;
        owner._rulesListRequest = 0;
        owner._guardRulesResume = function(ok) { test.guardResult = ok; };
        owner.unsavedChangesRegistry = { rules: false };
        controller = createTemporaryObject(controllerComponent, test, { root: owner });
        verify(controller !== null);
    }

    function completeMerge() {
        controller._completeRulesActivation({}, "merged",
            controller._activationContext(true, false));
    }

    function test_incomplete_read_keeps_linked_file_intact_data() {
        return [
            { tag: "failed or superseded", ok: false, published: false },
            { tag: "no table published", ok: true, published: false }
        ];
    }

    function test_incomplete_read_keeps_linked_file_intact(data) {
        completeMerge();
        verify(refresh !== null);
        refresh(data.ok, data.published);
        compare(writes, 0, "an unpublished result cannot start the linked-file export");
    }

    function test_published_merge_exports() {
        completeMerge();
        verify(refresh !== null);
        compare(expectedRevision, "merged");
        refresh(true, true);
        compare(writes, 1);
        verify(exportAllowed());
    }

    function test_edit_after_publish_does_not_export_draft() {
        completeMerge();
        refresh(true, true);
        verify(exportAllowed());
        owner.unsavedChangesRegistry = { rules: true };
        verify(!exportAllowed(), "a draft created while checking the file must stay in the editor");
    }

    function test_other_revision_does_not_export() {
        completeMerge();
        owner.rulesBaseRevision = "other";
        refresh(true, true);
        compare(writes, 0, "a different revision cannot start the linked-file export");
    }

    function test_premerge_rows_cannot_confirm_guard_or_baselines() {
        completeMerge();
        compare(dirtyBaselineCaptures, 0);
        compare(driftBaselineCaptures, 0);
        compare(guardResult, null);
        refresh(false, false);
        compare(guardResult, false);
    }

    function test_edit_after_submit_blocks_merge_readback() {
        var activation = controller._activationContext(true, false);
        visibleRows = [{ matchValue: "later-edit.example" }];
        owner._rulesLocalEditGeneration = 1;
        owner.unsavedChangesRegistry = { rules: true };
        owner._offlineRulesPendingPush = true;
        controller._completeRulesActivation({}, "merged", activation);
        compare(refresh, null, "automatic readback must preserve the newer draft");
        compare(dirtyBaselineCaptures, 0);
        compare(guardResult, false);
        compare(writes, 0);
        compare(owner._offlineRulesPendingPush, true);
    }

    function test_direct_apply_confirms_its_own_request() {
        controller.submitter = {
            applyNow: function(json, origin, expect, done) {
                done(true, { payload: {}, state: { rulesJson: json } });
            }
        };
        controller.applyWithoutReview("test", function(ok) { test.guardResult = ok; }, null);
        compare(guardResult, true);
        compare(dirtyBaselineCaptures, 1);
        compare(writes, 1);
    }

    function test_late_refusal_preserves_newer_draft_data() {
        return [
            { tag: "failed", incomplete: false },
            { tag: "partially applied", incomplete: true }
        ];
    }

    function test_late_refusal_preserves_newer_draft(data) {
        var settle;
        controller.submitter = {
            commit: function(state, token, done) { settle = done; return true; },
            describeFailure: function() { return "failed in fixture"; }
        };
        controller._executeRulesActivation("test");
        verify(settle !== undefined);
        owner._rulesLocalEditGeneration++;
        owner.unsavedChangesRegistry = { rules: true };
        owner._offlineRulesPendingPush = true;
        settle(false, { incomplete: data.incomplete, code: "forbidden", failure: "" });
        compare(owner.unsavedChangesRegistry.rules, true);
        compare(owner._offlineRulesPendingPush, true);
        compare(writes, 0);
    }

    function test_bound_export_waits_for_matching_comments_data() {
        return [
            { tag: "own active push during slow export of unchanged file", pushRevision: "merged",
                writes: 1, handEdited: false },
            { tag: "own active push with a hand-edited file", pushRevision: "merged",
                writes: 1, handEdited: true },
            { tag: "new active push", pushRevision: "external", writes: 0, handEdited: false }
        ];
    }

    function test_bound_export_waits_for_matching_comments(data) {
        var app = createTemporaryObject(mainComponent, test);
        verify(app !== null);
        app.backendServiceBacked = true;
        app.backendStatus = { kind: "connected" };
        app.updatePrefs({ lastSavedPathPrimary: "/nrr-test-merged.rules", exportIncludeComments: true });
        app._mergeApplyPendingWrite = true;
        app._filesSyncDirtyPrimary = true;
        app.reviewFlowController._completeRulesActivation({}, "merged",
            app.reviewFlowController._activationContext(true, false));
        var list = "list-" + nrrNativeBridge.lists;
        app.rpc.handleRpcResponse(list, true, { "base-revision": "merged", rows: [
            { "rule-type": "exact-fqdn", "match-value": "merged.example.com",
                "target-route": "primary", enabled: true }
        ] }, "", "");
        compare(writeDispatches, 0);
        compare(fileVersionRecords, 0);
        var comments = {};
        var row = { ruleType: "exact-fqdn", matchValue: "merged.example.com",
            targetRoute: "primary", enabled: true };
        comments[Rules.sidecarRuleSignatureString(row)] = "comment from sidecar";
        app.rpc.handleRpcResponse("comments-" + nrrNativeBridge.commentReads, true,
            { comments: comments }, "", "");
        compare(app.rulesModel.get(0).comment, "comment from sidecar");
        app.handlePushEvent("merge-fixture", 1, {
            type: "revision-status-changed", "revision-id": data.pushRevision, status: "active"
        });
        if (data.pushRevision === "merged") wait(600);
        app.rpc.handleRpcResponse("passthrough", true, { sections: {} }, "", "");
        compare(writeDispatches, data.writes);
        if (data.writes === 0) return;
        compare(fileVersionRecords, 0, "the merge cannot reclassify the old file before checking it");
        compare(writePayload.overwrite, false);
        verify(writePayload.text.indexOf("merged.example.com") >= 0);
        verify(writePayload.text.indexOf("comment from sidecar") >= 0);
        if (data.handEdited) {
            app.rpc.handleRpcResponse("write", false, {}, "rules-file-hand-edited", "");
            tryCompare(app.rulesFileEditedDialog, "opened", true);
            compare(app._filesSyncDirtyPrimary, true);
        } else {
            app.rpc.handleRpcResponse("write", true, { written: true }, "", "");
            compare(app.rulesFileEditedDialog.opened, false);
            compare(app._filesSyncDirtyPrimary, false);
        }
    }

    function test_editor_changes_during_passthrough_read_keep_file_intact() {
        var writer = createTemporaryObject(writerComponent, test);
        verify(writer.canWrite);
        var current = true;
        writer.writeRoute("primary", "fixture.rules", {
            count: 1,
            get: function() { return { ruleType: "exact-fqdn", targetRoute: "primary",
                enabled: true, matchValue: "later-edit.example" }; }
        }, false, "windows", null, false, false, function() { return current; });
        verify(finishPassthroughRead !== null);
        current = false;
        finishPassthroughRead(true, { sections: {} }, "");
        compare(writeDispatches, 0, "an obsolete merge must stop before dispatching the write");
    }
}
