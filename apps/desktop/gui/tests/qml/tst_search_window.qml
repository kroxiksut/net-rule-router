import QtQuick
import QtQuick.Controls
import QtTest
import "../../../qml" as Product
import "../../../qml/lib/rules.js" as Rules

Item {
    id: fixture
    width: 1180
    height: 760
    property var testSettings: ({})
    property QtObject nrrNativeBridge: null
    QtObject {
        id: rulePermissionBridge
        function rpcRetentionSettingsGet() { return ""; }
        function rpcServiceStabilityConfigGet() { return "rule-permission"; }
    }
    QtObject {
        id: cleanupBridge
        property int serial: 0
        property var overlapRequests: ({})
        property string reviewExport: ""
        property int reviewExportWrites: 0
        property int emptyCommentGcCalls: 0
        function rpcRetentionSettingsGet() { return ""; }
        function rpcRulesOverlaps(rulesJson) {
            const id = "cleanup-" + (++serial);
            overlapRequests[id] = rulesJson;
            return id;
        }
        property int listSerial: 0
        function rpcRulesList() { return "cleanup-list-" + (++listSerial); }
        function rpcSidecarCommentReadAll() { return "review-comments"; }
        function rpcSidecarCommentGc(kept) {
            if (kept.length === 0) ++emptyCommentGcCalls;
            return "";
        }
        function rpcUserSettingsRulesFileWrite(payload) {
            if (payload.path !== "/nrr-test-overlap.rules") return "";
            reviewExport = payload.text;
            return "review-export-" + (++reviewExportWrites);
        }
        function readFileBytes(path) {
            return path === "/nrr-test-overlap.rules" && reviewExport !== "" ? "captured" : "";
        }
        function decodeBase64Utf8(bytes) { return bytes === "captured" ? reviewExport : ""; }
    }
    QtObject {
        id: bundledRulesBridge
        function detectOsLocale() { return "en_US"; }
        function listCountryPresets(country) { return "[]"; }
        function listAllPresets(query) { return '[{"country":"ru","pack":"osnovnoy-i-zarubezh"}]'; }
        function resolvePresetPath(path) { return "/nrr-test-presets/" + path; }
        function readFileBytes(path) { return path.indexOf("/nrr-test-presets/") === 0 ? "dGVzdA==" : ""; }
    }
    QtObject {
        id: driftHashBridge
        property int serial: 0
        property int listSerial: 0
        function rpcRetentionSettingsGet() { return ""; }
        function rpcRulesList() { return "drift-list-" + (++listSerial); }
        function rpcCanonicalRulesHash(json) { return "drift-hash-" + (++serial); }
    }
    QtObject {
        id: pendingCommentBridge
        function rpcRetentionSettingsGet() { return ""; }
        function rpcRulesList() { return "pending-list"; }
        function rpcSidecarCommentReadAll() { return "pending-comments"; }
        function rpcSidecarCommentWrite() { return "pending-write"; }
    }
    property var nrrLaunchContext: ({
        windowTitle: "NetRuleRouter",
        preferences: { firstRunCompleted: true, acceptedEulaVersion: 1,
                       themeMode: testSettings.mode, fontScalePercent: testSettings.scale },
        backendStatus: { kind: "service-not-installed" },
        backendServiceBacked: false,
        searchCatalog: testSettings.searchCatalog
    })

    Component { id: mainComponent; Product.Main { visible: true } }

    TestCase {
        name: "SearchWindow"
        when: windowShown
        property var app

        function findItem(item, predicate) {
            if (!item) return null;
            if (predicate(item)) return item;
            var children = item.children || [];
            for (var i = 0; i < children.length; i++) {
                var found = findItem(children[i], predicate);
                if (found) return found;
            }
            return null;
        }

        function init() {
            app = mainComponent.createObject(fixture);
            verify(app !== null, "the complete product window loads");
            tryVerify(function() { return app.sectionLoadsAsync; }, 5000);
            app.requestActivate();
        }

        function cleanup() {
            if (app) app.destroy();
            fixture.nrrNativeBridge = null;
            cleanupBridge.overlapRequests = ({});
        }

        function openResult(id) {
            var sidebar = findItem(app.contentItem, function(item) {
                return typeof item.activateSearchResult === "function";
            });
            verify(sidebar !== null, "the real navigation sidebar loads");
            var entries = sidebar.searchEntries();
            for (var i = 0; i < entries.length; i++) {
                if (entries[i].id === id) {
                    sidebar.activateSearchResult(entries[i]);
                    return;
                }
            }
            fail("missing catalog entry " + id);
        }

        function test_cleanup_lists_overlaps_without_permission_to_delete() {
            fixture.nrrNativeBridge = cleanupBridge;
            app.rulesModel.clear();
            app.rulesModel.append({ id: "wildcard", targetRoute: "primary",
                enabled: true, ruleType: "suffix-domain", matchValue: "example.com" });
            app.rulesModel.append({ id: "exact", targetRoute: "primary",
                enabled: true, ruleType: "exact-fqdn", matchValue: "api.example.com" });
            var pair = { apex: "example.com", "apex-route": "primary", "apex-rule-id": "wildcard",
                "covered-host": "api.example.com", "covered-route": "primary",
                "covered-rule-id": "exact", redundant: true };
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [pair], "cleanup-available": false }, "", "");
            var dialog = app.rulesOverlapCleanupDialog;
            dialog.selectAllActionable();
            verify(!app.removeOverlapPairs([app.overlapPairSelectionKey(pair)],
                app.rulesOverlapSelectionRevision), "inspection must not delete");
            compare(app.rulesModel.count, 2);
            compare(dialog.checkedActionableKeys().length, 0);
            compare(dialog._deliberate().length, 1);
        }

        function test_cleanup_cannot_remove_a_match_without_enforcement_proof() {
            fixture.nrrNativeBridge = cleanupBridge;
            app.rulesModel.clear();
            app.rulesModel.append({ id: "wildcard", targetRoute: "primary",
                enabled: true, ruleType: "suffix-domain", matchValue: "example.com" });
            app.rulesModel.append({ id: "exact", targetRoute: "primary",
                enabled: true, ruleType: "exact-fqdn", matchValue: "api.example.com",
                comment: "must survive" });
            var pair = { apex: "example.com", "apex-route": "primary", "apex-rule-id": "wildcard",
                "covered-host": "api.example.com", "covered-route": "primary",
                "covered-rule-id": "exact", redundant: true };
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [pair], "cleanup-available": true }, "", "");
            compare(app.overlapActionablePairs().length, 0,
                "a hostname match is not proof of an equivalent address plan");
            verify(!app.removeOverlapPairs([app.overlapPairSelectionKey(pair)],
                app.rulesOverlapSelectionRevision), "an unproven pair must not be deleted");
            compare(app.rulesModel.count, 2);
            compare(app.rulesModel.get(1).comment, "must survive");
        }

        function test_cleanup_waits_for_current_rules_before_deleting() {
            fixture.nrrNativeBridge = cleanupBridge;
            app.rulesModel.clear();
            app.rulesModel.append({ id: "wildcard", targetRoute: "primary",
                enabled: true, ruleType: "suffix-domain", matchValue: "example.com" });
            app.rulesModel.append({ id: "exact", targetRoute: "primary",
                enabled: true, ruleType: "exact-fqdn", matchValue: "api.corp.example.com" });
            var pair = {
                apex: "example.com",
                "apex-route": "primary",
                "apex-rule-id": "wildcard",
                "covered-host": "api.corp.example.com",
                "covered-route": "primary",
                "covered-rule-id": "exact",
                redundant: true, "cleanup-eligible": true
            };
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [pair], "cleanup-available": true }, "", "");
            var keys = [app.overlapPairSelectionKey(pair)];
            compare(app.overlapActionablePairs().length, 1);
            var dialog = app.rulesOverlapCleanupDialog;
            dialog.selectAllActionable();
            compare(dialog.checkedActionableKeys().length, 1);

            app.rulesModel.append({ id: "rival", targetRoute: "secondary",
                enabled: true, ruleType: "suffix-domain", matchValue: "corp.example.com" });
            app.removeOverlapPairs(keys);
            compare(app.rulesModel.count, 3);
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [Object.assign({}, pair, { redundant: false })], "cleanup-available": true }, "", "");
            compare(dialog.checkedKeys[0], keys[0]);
            compare(dialog.checkedActionableKeys().length, 0);
            app.removeOverlapPairs(keys);
            compare(app.rulesModel.count, 3);
        }

        function test_cleanup_requires_new_selection_when_refresh_reuses_rule_ids() {
            fixture.nrrNativeBridge = cleanupBridge;
            app.rulesModel.clear();
            app.rulesModel.append({ id: "wildcard", targetRoute: "primary",
                enabled: true, ruleType: "suffix-domain", matchValue: "example.com" });
            app.rulesModel.append({ id: "exact", targetRoute: "primary",
                enabled: true, ruleType: "exact-fqdn", matchValue: "old.example.com" });
            var pair = {
                apex: "example.com", "apex-route": "primary", "apex-rule-id": "wildcard",
                "covered-host": "old.example.com", "covered-route": "primary",
                "covered-rule-id": "exact", redundant: true, "cleanup-eligible": true
            };
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [pair], "cleanup-available": true }, "", "");
            var dialog = app.rulesOverlapCleanupDialog;
            dialog.selectAllActionable();
            compare(dialog.checkedActionableKeys().length, 1);

            app.rulesModel.setProperty(1, "matchValue", "replacement.example.com");
            app.refreshRulesOverlaps();
            var fresh = Object.assign({}, pair, { "covered-host": "replacement.example.com" });
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [fresh], "cleanup-available": true }, "", "");
            dialog.removeRequested(dialog.checkedActionableKeys());
            compare(app.rulesModel.count, 2, "a replacement sharing the old ID needs fresh consent");
            compare(app.rulesModel.get(1).matchValue, "replacement.example.com");
            dialog.selectAllActionable();
            dialog.removeRequested(dialog.checkedActionableKeys());
            compare(app.rulesModel.count, 1, "fresh consent can remove the replacement");
        }

        function test_cleanup_keep_protects_the_exact_rule_under_two_wildcards() {
            fixture.nrrNativeBridge = cleanupBridge;
            app.rulesModel.clear();
            app.rulesModel.append({ id: "wide", targetRoute: "primary",
                enabled: true, ruleType: "suffix-domain", matchValue: "example.com" });
            app.rulesModel.append({ id: "narrow", targetRoute: "primary",
                enabled: true, ruleType: "suffix-domain", matchValue: "corp.example.com" });
            app.rulesModel.append({ id: "exact", targetRoute: "primary",
                enabled: true, ruleType: "exact-fqdn", matchValue: "api.corp.example.com" });
            var wide = {
                apex: "example.com", "apex-route": "primary", "apex-rule-id": "wide",
                "covered-host": "api.corp.example.com", "covered-route": "primary",
                "covered-rule-id": "exact", redundant: true, "cleanup-eligible": true
            };
            var narrow = Object.assign({}, wide, { apex: "corp.example.com", "apex-rule-id": "narrow" });
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [wide, narrow], "cleanup-available": true }, "", "");
            var dialog = app.rulesOverlapCleanupDialog;
            dialog.selectAllActionable();
            compare(dialog.checkedActionableKeys().length, 2);
            dialog.keepRequested([app.overlapPairKey(wide)]);
            var checked = dialog.checkedActionableKeys();
            if (checked.length > 0) dialog.removeRequested(checked);
            compare(app.rulesModel.count, 3, "keeping the exact rule protects it under either wildcard");
            compare(app.overlapActionablePairs().length, 0);
            compare(app.prefs.rulesOverlapKeepSig, app.overlapPairKey(wide),
                "existing pair-shaped preference remains readable");
            app.rulesModel.remove(0);
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [narrow], "cleanup-available": true }, "", "");
            compare(app.overlapActionablePairs().length, 0,
                "the saved keep still applies after replacing the covering pair");
        }

        function test_cleanup_review_can_hide_details_without_hiding_exceptions() {
            app.requestSectionChange("rules");
            var rulesSection = null;
            tryVerify(function() {
                rulesSection = findItem(app.contentItem, function(item) {
                    return typeof item.rebuildDisplay === "function"
                        && typeof item.filterRoute === "string";
                });
                return rulesSection !== null;
            });
            fixture.nrrNativeBridge = cleanupBridge;
            app.backendServiceBacked = true;
            app.backendStatus = { kind: "connected" };
            app.localeCatalog = { en: { "rules.auto-origin.site-companion": "Needed for {site} to work" } };
            app.rulesModel.clear();
            app.rulesModel.append({ id: "parent", targetRoute: "primary",
                enabled: true, ruleType: "suffix-domain", matchValue: "example.com",
                comment: "Covering parent note" });
            app.rulesModel.append({ id: "child", targetRoute: "primary",
                enabled: true, ruleType: "exact-fqdn", matchValue: "api.example.com",
                comment: "Review source note", originReason: "site-companion",
                originAnchor: "", originAdded: "2026-12-01" });
            app.rulesModel.append({ id: "exception", targetRoute: "primary",
                enabled: false, ruleType: "exact-fqdn", matchValue: "off.example.com" });
            app.rulesBaseRevision = "reviewed-revision";
            app._captureRulesDirtyBaseline();
            app._confirmRulesNavigationRevision(app._rulesNavigationReadGeneration,
                "reviewed-revision", app._rulesModelToRowArray());
            var canonical = app._buildRulesJsonFromModel();
            cleanupBridge.reviewExport = "";
            cleanupBridge.reviewExportWrites = 0;
            function exportRules(done) {
                app.boundFilesController.writer.writeRoute("primary", "/nrr-test-overlap.rules",
                    app.rulesModel, true, app.platformProfile.os, done);
            }
            var firstWrite = false;
            exportRules(function(ok, changed) { firstWrite = ok && changed; });
            app.rpc.handleRpcResponse("review-export-1", true, {}, "", "");
            verify(firstWrite);
            verify(cleanupBridge.reviewExport.indexOf("api.example.com") >= 0);
            var pair = { apex: "example.com", "apex-route": "primary", "apex-rule-id": "parent",
                "covered-host": "api.example.com", "covered-route": "primary",
                "covered-rule-id": "child", redundant: true };
            var exception = Object.assign({}, pair, { "covered-host": "off.example.com",
                "covered-rule-id": "exception", redundant: false });
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [pair, exception], "cleanup-available": false,
                  "review-groups": [{ apex: "example.com", route: "primary", count: 99,
                      members: [{ route: "primary", "rule-id": "child" }] }] }, "", "");
            var dialog = app.rulesOverlapCleanupDialog;
            dialog.rulesSection = rulesSection;
            dialog.open();
            var toggle = findChild(dialog.contentItem, "overlapDetailsToggle");
            verify(toggle && toggle.visible, "details toggle for same-route matches");
            function shows(prefix) {
                return !!findItem(dialog.contentItem, function(item) {
                    return item.visible && String(item.text || "").indexOf(prefix) === 0;
                });
            }
            verify(shows("api.example.com ("));
            verify(shows("Comment: Review source note"));
            verify(shows("Needed for a site you use to work"));
            var sourceAction = findChild(dialog.contentItem, "overlapCoveredRuleAction-primary-child");
            verify(sourceAction && sourceAction.visible,
                   "an expanded pair exposes its exact source row");
            mouseClick(toggle);
            verify(!shows("api.example.com ("));
            verify(shows("off.example.com ("));
            verify(shows("*.example.com ("));
            verify(!!findItem(dialog.contentItem, function(item) {
                return item.visible && String(item.text || "").indexOf(": 1 covered") >= 0;
            }), "the group count comes from its original rule identities");
            var sameExport = false;
            exportRules(function(ok, changed) { sameExport = ok && !changed; });
            verify(sameExport);
            compare(cleanupBridge.reviewExportWrites, 1);
            mouseClick(toggle);
            verify(shows("api.example.com ("));
            app.selectedRule = 0;
            rulesSection._setRowSelected(0, true);
            rulesSection.filterRoute = "secondary";
            rulesSection.rebuildDisplay();
            sourceAction = findChild(dialog.contentItem, "overlapCoveredRuleAction-primary-child");
            sourceAction.clicked();
            verify(dialog.visible);
            compare(app.selectedRule, 0);
            compare(rulesSection.filterRoute, "secondary");
            compare(rulesSection.selectedCount, 1);
            rulesSection.filterRoute = "all";
            rulesSection.searchText = "Covering parent note";
            rulesSection.rebuildDisplay();
            sourceAction.clicked();
            verify(dialog.visible);
            compare(app.selectedRule, 0);
            compare(rulesSection.searchText, "Covering parent note");
            rulesSection.searchText = "api.example.com";
            rulesSection.rebuildDisplay();
            sourceAction.clicked();
            verify(dialog.visible);
            compare(app.selectedRule, 0);
            compare(rulesSection.searchText, "api.example.com");
            rulesSection.searchText = "";
            rulesSection.rebuildDisplay();
            app.rulesBaseRevision = "replacement-revision";
            sourceAction.clicked();
            verify(dialog.visible);
            compare(app.selectedRule, 0);
            verify(dialog.navigationMessage.indexOf("changed") >= 0);
            app.rulesBaseRevision = "reviewed-revision";
            app.setUnsavedChanges("rules", true);
            sourceAction.clicked();
            verify(dialog.visible);
            compare(app.selectedRule, 0);
            verify(app.rulesNotAppliedToService);
            app.setUnsavedChanges("rules", false);
            app._offlineRulesPendingPush = true;
            sourceAction.clicked();
            var parkedDraftRejected = dialog.visible && app.selectedRule === 0;
            if (!dialog.visible) dialog.open();
            app.selectedRule = 0;
            app._offlineRulesPendingPush = false;
            app.rulesBulkLoading = true;
            sourceAction.clicked();
            verify(dialog.visible);
            compare(app.selectedRule, 0);
            verify(dialog.navigationMessage.indexOf("changed") >= 0);
            app.rulesBulkLoading = false;
            compare(app.section, "rules");
            verify(rulesSection._uniqueVisibleOverlapRule("primary", "parent") >= 0,
                "the parent is in the refreshed table");
            verify(rulesSection._uniqueVisibleOverlapRule("primary", "child") >= 0,
                "the child is in the refreshed table");
            sourceAction.clicked();
            tryVerify(function() { return !dialog.visible; }, 5000,
                "source action should close the review: " + dialog.navigationMessage);
            compare(app.selectedRule, 1);
            compare(rulesSection.selectedCount, 1);
            compare(app.rulesModel.count, 3);
            compare(app._buildRulesJsonFromModel(), canonical);
            app.rulesModel.append({ id: "child", targetRoute: "primary",
                enabled: true, ruleType: "exact-fqdn", matchValue: "another.example.com" });
            app._captureRulesDirtyBaseline();
            rulesSection.rebuildDisplay();
            compare(rulesSection._uniqueVisibleOverlapRule("primary", "child"), -1,
                "the duplicated source ID is ambiguous even with the filters cleared");
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [pair, exception], "cleanup-available": false }, "", "");
            dialog.open();
            sourceAction = findChild(dialog.contentItem, "overlapCoveredRuleAction-primary-child");
            sourceAction.clicked();
            verify(dialog.visible);
            compare(app.selectedRule, 1);
            verify(dialog.navigationMessage !== "");
            compare(rulesSection.selectedCount, 1);
            dialog.close();
            app.rulesModel.remove(3);
            app._captureRulesDirtyBaseline();
            rulesSection.rebuildDisplay();
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [pair], "cleanup-available": false }, "", "");
            app.selectedRule = 0;
            dialog.open();
            sourceAction = findChild(dialog.contentItem, "overlapCoveredRuleAction-primary-child");
            app._refreshRulesFromService({ silent: true, ifStale: true });
            var oldList = "cleanup-list-" + cleanupBridge.listSerial;
            app.handlePushEvent("review-subscription", 1, {
                type: "revision-status-changed", "revision-id": "new-active-revision", status: "active"
            });
            app.rpc.handleRpcResponse(oldList, true, { "base-revision": "reviewed-revision" }, "", "");
            sourceAction.clicked();
            var deferredRereadRejected = dialog.visible && app.selectedRule === 0;
            compare([parkedDraftRejected, deferredRereadRejected], [true, true],
                "the parked draft and the revision awaiting reread must both preserve focus");
            compare(rulesSection.selectedCount, 1);
            // A broadcast baseline event can leave this user's revision unchanged.
            app._refreshRulesFromService({ silent: true, ifStale: true });
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true,
                { "base-revision": "reviewed-revision" }, "", "");
            sourceAction.clicked();
            tryCompare(dialog, "visible", false);
            compare(app.selectedRule, 1);

            app._overlaySidecarCommentsOntoRulesModel();
            var comments = {};
            comments[Rules.sidecarRuleSignatureString(app.rulesModel.get(1))] = "Loaded local comment";
            app.rpc.handleRpcResponse("review-comments", true, { comments: comments }, "", "");
            verify(!app.rulesNotAppliedToService);
            rulesSection.rebuildDisplay();
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: [pair], "cleanup-available": false }, "", "");
            app.selectedRule = 0;
            dialog.open();
            verify(shows("Comment: Loaded local comment"));
            sourceAction = findChild(dialog.contentItem, "overlapCoveredRuleAction-primary-child");
            sourceAction.clicked();
            tryVerify(function() { return !dialog.visible; }, 5000,
                "the applied source must still be reachable after its local comment was read: "
                + dialog.navigationMessage);
            compare(app.selectedRule, 1);
        }

        function test_cleanup_review_does_not_confirm_a_chunked_list_interleaved_with_an_import() {
            fixture.nrrNativeBridge = cleanupBridge;
            app.backendServiceBacked = true;
            app.backendStatus = { kind: "connected" };
            var rows = [];
            for (var i = 0; i < 76; i++) {
                rows.push({ id: String(i), "rule-type": "exact-fqdn",
                    "match-value": "service-" + i + ".example.com", "target-route": "primary", enabled: true });
            }
            app._refreshRulesFromService({ silent: true });
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true,
                { "base-revision": "chunked-service-revision", rows: rows }, "", "");
            verify(app.rulesBulkLoading);
            app.presetImportController._applyImportReplace("both", {
                primary: [ { ruleType: "suffix-domain", matchValue: "draft.example.com", targetRoute: "primary", enabled: true },
                    { ruleType: "exact-fqdn", matchValue: "api.draft.example.com", targetRoute: "primary", enabled: true } ]
            });
            app._offlineRulesPendingPush = true;
            tryCompare(app, "rulesBulkLoading", false);
            compare(app.rulesModel.count, 2, "an older service batch must not enter the imported book");
            verify(app._offlineRulesPendingPush);
            compare(app.rulesModel.get(0).matchValue, "draft.example.com");
            verify(app._rulesNavigationConfirmedRevision !== "chunked-service-revision");
            app._refreshRulesFromService({ silent: true });
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true,
                { "base-revision": "chunked-service-revision", rows: rows }, "", "");
            tryCompare(app, "rulesBulkLoading", false);
            compare(app.rulesModel.count, rows.length);
            verify(!app._offlineRulesPendingPush);
            compare(app._rulesNavigationConfirmedRevision, app.rulesBaseRevision);
            compare(app._rulesNavigationConfirmedGeneration, app._rulesNavigationReadGeneration);
        }

        function test_cleanup_review_does_not_confirm_a_form_edit_during_a_chunked_list() {
            app.requestSectionChange("rules");
            var rulesSection = null;
            tryVerify(function() {
                rulesSection = findItem(app.contentItem, function(item) {
                    return typeof item.focusCoveredRule === "function"
                        && typeof item.filterRoute === "string";
                });
                return rulesSection !== null;
            });
            fixture.nrrNativeBridge = cleanupBridge;
            app.backendServiceBacked = true;
            app.backendStatus = { kind: "connected" };
            var rows = [];
            for (var i = 0; i < 76; i++) {
                rows.push({ id: "wire-" + (75 - i), "rule-type": i === 1 ? "suffix-domain" : "exact-fqdn",
                    "match-value": i === 1 ? "example.com" : "service-" + i + ".example.com",
                    "target-route": "primary", enabled: true });
            }
            function analyzeSource() {
                const book = app._buildRulesJsonFromModel();
                var pair = { apex: "example.com", "apex-route": "primary",
                    "apex-rule-id": Rules.sequentialRuleId(1), "covered-host": app.rulesModel.get(0).matchValue,
                    "covered-route": "primary", "covered-rule-id": Rules.sequentialRuleId(0), redundant: true };
                tryVerify(function() {
                    if (!app._rulesOverlapInFlight) app.refreshRulesOverlaps();
                    // A preview can send another request while the full book
                    // is still in flight. Reply to each pending request once.
                    for (const id of Object.keys(app.rpc.pendingRpc)) {
                        if (!Object.prototype.hasOwnProperty.call(cleanupBridge.overlapRequests, id)) continue;
                        const pairs = cleanupBridge.overlapRequests[id] === book ? [pair] : [];
                        app.rpc.handleRpcResponse(id, true, { pairs: pairs, "cleanup-available": false }, "", "");
                    }
                    return app._rulesOverlapBookJson === book && !app._rulesOverlapStale
                        && app.rulesOverlapPairs.length === 1
                        && app.rulesOverlapPairs[0]["covered-host"] === pair["covered-host"];
                });
                return pair;
            }
            app._refreshRulesFromService({ silent: true });
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true,
                { "base-revision": "previous-revision", rows: rows.slice(0, 2) }, "", "");
            app._refreshRulesFromService({ silent: true });
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true,
                { "base-revision": "chunked-service-revision", rows: rows }, "", "");
            verify(app.rulesBulkLoading);
            app.editingRule = 0;
            app.ruleDialog.resetForEdit();
            app.ruleDialog.localValue = "draft.example.com";
            app.saveRule();
            compare(app.rulesModel.get(0).matchValue, "draft.example.com");
            tryCompare(app, "rulesBulkLoading", false);
            compare(app.rulesModel.get(0).matchValue, "draft.example.com");
            verify(app.unsavedChangesRegistry.rules, "a service read must not clear a draft made during loading");
            compare(app.rulesBaseRevision, "previous-revision");
            verify(app._rulesNavigationConfirmedIdentity !== app._rulesNavigationIdentity(app._buildRulesJsonFromModel()),
                "the response must never confirm a form edit the service did not return");
            rulesSection.rebuildDisplay();
            var draftPair = analyzeSource();
            app.selectedRule = 1;
            verify(app.focusCoveredRule(draftPair, app.rulesOverlapSelectionRevision, rulesSection) !== "");
            compare(app.selectedRule, 1);

            app._refreshRulesFromService({ silent: true });
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true,
                { "base-revision": "chunked-service-revision", rows: rows }, "", "");
            tryCompare(app, "rulesBulkLoading", false);
            compare(app.rulesModel.get(0).matchValue, "service-0.example.com");
            compare(app._rulesNavigationConfirmedRevision, app.rulesBaseRevision);
            compare(app._rulesNavigationConfirmedGeneration, app._rulesNavigationReadGeneration);
            compare(app._rulesNavigationConfirmedIdentity, app._rulesNavigationIdentity(app._buildRulesJsonFromModel()));
            compare(app.rulesModel.get(0).id, Rules.sequentialRuleId(0));
            compare(app.rulesModel.get(1).id, Rules.sequentialRuleId(1));
            rulesSection.rebuildDisplay();
            var appliedPair = analyzeSource();
            compare(app.focusCoveredRule(appliedPair, app.rulesOverlapSelectionRevision, rulesSection), "");
            compare(app.selectedRule, 0);

            app.rulesModel.move(0, 1, 1);
            rulesSection.rebuildDisplay();
            verify(app.focusCoveredRule(appliedPair, app.rulesOverlapSelectionRevision, rulesSection) !== "",
                "the active review cannot focus a source moved after analysis");
        }

        function test_rules_list_ignores_out_of_order_replies() {
            fixture.nrrNativeBridge = cleanupBridge;
            function reply(serial, revision) {
                app.rpc.handleRpcResponse("cleanup-list-" + serial, true, {
                    "base-revision": revision, rows: [{ "rule-type": "exact-fqdn",
                        "match-value": revision + ".example.com", "target-route": "primary", enabled: true }]
                }, "", "");
            }
            var oldResult = null;
            app._refreshRulesFromService({ silent: true, onComplete: function(ok) { oldResult = ok; } });
            var oldList = cleanupBridge.listSerial;
            app._refreshRulesFromService({ silent: true });
            reply(cleanupBridge.listSerial, "new-revision");
            reply(oldList, "old-revision");
            compare(app.rulesBaseRevision, "new-revision");
            compare(app.rulesModel.get(0).matchValue, "new-revision.example.com");
            compare(oldResult, false);
        }

        function test_rules_list_push_invalidates_a_batch_before_publish() {
            fixture.nrrNativeBridge = cleanupBridge;
            app.backendServiceBacked = true;
            app.backendStatus = { kind: "connected" };
            app._refreshRulesFromService({ silent: true });
            var baseline = { "rule-type": "exact-fqdn", "match-value": "published.example.com",
                "target-route": "primary", enabled: true };
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true,
                { "base-revision": "published", rows: [baseline] }, "", "");
            var result = null;
            app._refreshRulesFromService({ silent: true, onComplete: function(ok) { result = ok; } });
            var rows = [];
            for (var i = 0; i < 76; i++) rows.push(Object.assign({}, baseline, {
                "match-value": "unpublished-" + i + ".example.com"
            }));
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true,
                { "base-revision": "superseded", rows: rows }, "", "");
            verify(app.rulesBulkLoading);
            app.handlePushEvent("review-subscription", 1, {
                type: "revision-status-changed", "revision-id": "new-active-revision", status: "active"
            });
            tryCompare(app, "rulesBulkLoading", false);
            compare(app.rulesBaseRevision, "published");
            compare(app.rulesModel.count, 1);
            compare(app.rulesModel.get(0).matchValue, "published.example.com");
            compare(result, false);
        }

        function test_rules_comments_ignore_a_read_older_than_a_form_save() {
            fixture.nrrNativeBridge = cleanupBridge;
            app.rulesModel.clear();
            app.rulesModel.append({ id: "R-0001", ruleType: "exact-fqdn", targetRoute: "primary",
                matchValue: "example.com", enabled: true, comment: "original" });
            app._overlaySidecarCommentsOntoRulesModel();
            var comments = {};
            comments[Rules.sidecarRuleSignatureString(app.rulesModel.get(0))] = "original";
            app.editingRule = 0;
            app.ruleDialog.resetForEdit();
            app.ruleDialog.localComment = "";
            app.saveRule();
            compare(app.rulesModel.get(0).comment, "");
            app.rpc.handleRpcResponse("review-comments", true, { comments: comments }, "", "");
            compare(app.rulesModel.get(0).comment, "");
        }

        function test_rules_list_exact_revision_waits_for_current_comments_data() {
            return [
                { tag: "own-active", event: { type: "revision-status-changed",
                    "revision-id": "merged", status: "active" }, success: true },
                { tag: "other-active", event: { type: "revision-status-changed",
                    "revision-id": "other", status: "active" }, success: false },
                { tag: "push-gap", event: { type: "push-gap" }, success: false }
            ];
        }

        function test_rules_list_exact_revision_waits_for_current_comments(data) {
            fixture.nrrNativeBridge = cleanupBridge;
            app.backendServiceBacked = true;
            app.backendStatus = { kind: "connected" };
            var result = null;
            app._refreshRulesFromService({ silent: true, expectedBaseRevision: "merged",
                onComplete: function(ok) { result = ok; } });
            var serial = cleanupBridge.listSerial;
            app.handlePushEvent("review-subscription", 1, {
                type: "revision-status-changed", "revision-id": "merged", status: "active"
            });
            app.rpc.handleRpcResponse("cleanup-list-" + serial, true, { "base-revision": "merged",
                rows: [{ "rule-type": "exact-fqdn", "match-value": "example.com",
                    "target-route": "primary", enabled: true }] }, "", "");
            compare(app.rulesBaseRevision, "merged");
            compare(result, null, "exact refresh waits for the comment snapshot");
            app.handlePushEvent("review-subscription", 2, data.event);
            var comments = {};
            comments[Rules.sidecarRuleSignatureString(app.rulesModel.get(0))] = "merged comment";
            app.rpc.handleRpcResponse("review-comments", true, { comments: comments }, "", "");
            compare(result, data.success);
            if (data.success) compare(app.rulesModel.get(0).comment, "merged comment");
        }

        function test_rules_list_late_hash_cannot_replace_the_latest_baseline() {
            fixture.nrrNativeBridge = driftHashBridge;
            function load(revision) {
                app._refreshRulesFromService({ silent: true });
                app.rpc.handleRpcResponse("drift-list-" + driftHashBridge.listSerial, true, {
                    "base-revision": revision, rows: [{ "rule-type": "exact-fqdn",
                        "match-value": revision + ".example.com", "target-route": "primary", enabled: true }]
                }, "", "");
                return driftHashBridge.serial;
            }
            function answerHashes(lastHash, revision) {
                app.rpc.handleRpcResponse("drift-hash-" + (lastHash - 1), true,
                    { hash: revision + "-primary" }, "", "");
                app.rpc.handleRpcResponse("drift-hash-" + lastHash, true,
                    { hash: revision + "-secondary" }, "", "");
            }
            var oldHash = load("old");
            var newHash = load("new");
            answerHashes(newHash, "new");
            answerHashes(oldHash, "old");
            compare(app.rulesBaseRevision, "new");
            compare(app._driftServiceHashPrimary, "new-primary");
            compare(app._driftServiceHashSecondary, "new-secondary");
            compare(app._driftGuiHashPrimary, "new-primary");
            compare(app._driftGuiHashSecondary, "new-secondary");
        }

        function test_rules_list_exact_revision_keeps_a_pending_local_comment() {
            fixture.nrrNativeBridge = pendingCommentBridge;
            app.rulesModel.clear();
            app.rulesModel.append({ id: "R-0001", ruleType: "exact-fqdn", targetRoute: "primary",
                matchValue: "example.com", enabled: true, comment: "original" });
            app.editingRule = 0;
            app.ruleDialog.resetForEdit();
            app.ruleDialog.localComment = "pending local comment";
            app.saveRule();
            compare(app.rulesModel.get(0).comment, "pending local comment");
            var result = null;
            app._refreshRulesFromService({ silent: true, expectedBaseRevision: "merged",
                onComplete: function(ok) { result = ok; } });
            app.rpc.handleRpcResponse("pending-list", true, { "base-revision": "merged",
                rows: [{ "rule-type": "exact-fqdn", "match-value": "example.com",
                    "target-route": "primary", enabled: true }] }, "", "");
            var comments = {};
            comments[Rules.sidecarRuleSignatureString(app.rulesModel.get(0))] = "original";
            app.rpc.handleRpcResponse("pending-comments", true, { comments: comments }, "", "");
            compare(result, true);
            compare(app.rulesModel.get(0).comment, "pending local comment");
            app.rpc.handleRpcResponse("pending-write", true, {}, "", "");
        }

        function test_rules_linked_export_waits_for_sidecar_comments_data() {
            return [{ tag: "explicit", start: "explicit" }, { tag: "push", start: "push" },
                { tag: "tray", start: "tray" }];
        }

        function test_rules_linked_export_waits_for_sidecar_comments(data) {
            fixture.nrrNativeBridge = cleanupBridge;
            cleanupBridge.reviewExport = "";
            cleanupBridge.reviewExportWrites = 0;
            app.updatePrefs({ lastSavedPathPrimary: "/nrr-test-overlap.rules" });
            if (data.start === "explicit") app._refreshRulesFromService({ silent: false });
            else if (data.start === "push") app.boundFilesController._rereadAfterServiceWrite();
            else app.boundFilesController.handleRulesAddedFromTray();
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true, {
                "base-revision": "published", rows: [{ "rule-type": "exact-fqdn",
                    "match-value": "example.com", "target-route": "primary", enabled: true }]
            }, "", "");
            compare(cleanupBridge.reviewExportWrites, 0, "linked export must wait for comments");
            var comments = {};
            comments[Rules.sidecarRuleSignatureString(app.rulesModel.get(0))] = "local comment";
            app.rpc.handleRpcResponse("review-comments", true, { comments: comments }, "", "");
            compare(cleanupBridge.reviewExportWrites, 1);
            verify(cleanupBridge.reviewExport.indexOf("local comment") >= 0);
            app.rpc.handleRpcResponse("review-export-1", true, {}, "", "");
        }

        function test_rules_empty_read_only_collects_comments_after_a_confirmed_apply() {
            fixture.nrrNativeBridge = cleanupBridge;
            cleanupBridge.emptyCommentGcCalls = 0;
            app._refreshRulesFromService({ silent: true });
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true,
                { "base-revision": "empty", rows: [] }, "", "");
            compare(cleanupBridge.emptyCommentGcCalls, 0);
            app._refreshRulesFromService({ silent: true, expectedBaseRevision: "applied-empty", applied: true });
            app.rpc.handleRpcResponse("cleanup-list-" + cleanupBridge.listSerial, true,
                { "base-revision": "applied-empty", rows: [] }, "", "");
            compare(cleanupBridge.emptyCommentGcCalls, 1);
        }

        function test_cleanup_preserves_a_disabled_rule_with_the_same_host() {
            fixture.nrrNativeBridge = cleanupBridge;
            app.rulesModel.clear();
            app.rulesModel.append({ id: "spare", targetRoute: "primary" });
            app.rulesModel.append({ id: "disabled", targetRoute: "primary" });
            var pair = {
                apex: "example.com",
                "apex-route": "primary",
                "apex-rule-id": "wildcard",
                "covered-host": "api.example.com",
                "covered-route": "primary",
                "covered-rule-id": "spare",
                redundant: true, "cleanup-eligible": true
            };
            var pairs = [pair, Object.assign({}, pair, {
                "covered-rule-id": "disabled", redundant: false
            })];
            app.refreshRulesOverlaps();
            app.rpc.handleRpcResponse("cleanup-" + cleanupBridge.serial, true,
                { pairs: pairs, "cleanup-available": true }, "", "");
            var actionable = app.overlapActionablePairs();
            compare(actionable.length, 1);
            compare(app.overlapPairKey(actionable[0]), app.overlapPairKey(pairs[1]));
            app.removeOverlapPairs([app.overlapPairSelectionKey(actionable[0])]);
            compare(app.rulesModel.count, 1);
            compare(app.rulesModel.get(0).id, "disabled");
        }

        function test_existing_block_cards_follow_address_privacy_without_losing_actions() {
            app._onBlockNoticeRaised({ destination: "203.0.113.71", app: "browser.exe", reason: "blocked-by-rule", attempts: 1 }, "privacy-live");
            app._addBlockNoticeBacklogCard({ shown: ["203.0.113.72"], more: 0, count: 1, throughId: 934 });
            function entry(id) {
                return app.activeNotifications.filter(function(n) { return n.id === id; })[0];
            }
            tryVerify(function() { return entry("block-notice:privacy-live") && entry("block-notice-backlog:934"); }, 5000);
            verify(entry("block-notice:privacy-live").body.indexOf("203.0.113.71") >= 0);
            verify(entry("block-notice-backlog:934").body.indexOf("203.0.113.72") >= 0);
            app.adoptSharedPrefs({hideBlockNoticeAddresses: true});
            tryVerify(function() { return entry("block-notice:privacy-live").body.indexOf("203.0.113.71") < 0; }, 5000,
                "an already displayed notification must hide its address when another client enables privacy");
            verify(entry("block-notice-backlog:934").body.indexOf("203.0.113.72") < 0);
            compare(entry("block-notice:privacy-live").actionArg, "203.0.113.71", "the existing action keeps its target");
            app.adoptSharedPrefs({hideBlockNoticeAddresses: false});
            tryVerify(function() { return entry("block-notice:privacy-live").body.indexOf("203.0.113.71") >= 0; }, 5000,
                "a later explicit choice to show restores the same card");
            verify(entry("block-notice-backlog:934").body.indexOf("203.0.113.72") >= 0);
        }

        function test_search_reaches_a_lazily_loaded_routing_control() {
            compare(app.section, "interfaces-routes");
            openResult("setting.leak-protection");
            compare(app.section, "settings");
            var panel = null;
            tryVerify(function() {
                panel = findItem(app.contentItem, function(item) {
                    return typeof item._focusTarget === "function";
                });
                return panel !== null && panel._focusId === "leak-protection";
            }, 10000, "the deferred settings category consumes the request");
            var target = panel._focusTarget("leak-protection");
            tryVerify(function() { return target.activeFocus; }, 5000,
                      "the requested control receives keyboard focus");
        }

        function test_catalog_setting_opens_its_lazy_category_and_focuses_its_control() {
            compare(app.searchHighlightDuration, 4000, "the default highlight lasts four seconds");
            app.searchHighlightDuration = 700;
            var sidebar = findItem(app.contentItem, function(item) {
                return typeof item.activateSearchResult === "function";
            });
            var catalog = app.context.searchCatalog;
            catalog.push({ id: "setting.action.launch-on-startup", kind: "setting",
                gui_category: "application", surfaces: ["gui"], requires: [],
                title_key: "action.launch-on-startup", title_fallback: "Launch window on startup",
                path_key: "", path_fallback: "", description_key: "", description_fallback: "",
                aliases_key: "", aliases_fallback: "" });
            var entry = sidebar.searchEntries().filter(function(item) {
                return item.id === "setting.action.launch-on-startup";
            })[0];
            verify(entry !== undefined, "catalogued setting appears before its category is loaded");
            var search = findItem(sidebar, function(item) { return typeof item.placeholderText === "string"; });
            verify(search !== null);
            search.forceActiveFocus();
            sidebar.activateSearchResult(entry);
            compare(app.section, "settings");
            compare(app.settingsCategory, "application");
            var target = null;
            tryVerify(function() {
                target = findItem(app.contentItem, function(item) {
                    return item.searchTargetId === "setting.action.launch-on-startup";
                });
                return target && target.activeFocus;
            }, 10000, "the actual setting receives focus after lazy loading");
            compare(app.searchHighlightTarget, target, "the searched setting is visibly highlighted");
            verify(app.searchHighlightActive, "the highlight is temporary and initially active");
            tryVerify(function() {
                var outline = findItem(target, function(item) { return item.objectName === "search-result-highlight"; });
                return outline && outline.visible && outline.opacity > 0 && !outline.enabled;
            }, 500, "the outline is visible around the target without intercepting input");
            openResult("setting.action.launch-on-startup");
            tryVerify(function() { return app.searchHighlightTarget === target && app.searchHighlightActive; }, 5000,
                      "repeating a search starts the highlight again");
            tryVerify(function() { return !app.searchHighlightActive; }, 2000,
                      "the highlight disappears without user input");
            catalog.pop();
        }

        function test_catalog_setting_focuses_a_different_lazy_category() {
            openResult("setting.settings.field.show-notifications");
            compare(app.section, "settings");
            compare(app.settingsCategory, "notifications");
            tryVerify(function() {
                var target = findItem(app.contentItem, function(item) {
                    return item.searchTargetId === "setting.settings.field.show-notifications";
                });
                return target && target.activeFocus;
            }, 10000, "the notifications control receives focus after its category loads");
        }

        function test_search_rechecks_gui_state_before_navigating() {
            var sidebar = findItem(app.contentItem, function(item) {
                return typeof item.activateSearchResult === "function";
            });
            var target = sidebar.searchEntries().filter(function(item) {
                return item.id === "setting.settings.field.notify-suggestion-changes";
            })[0];
            verify(target !== undefined);
            app.prefs.showNotifications = false;
            sidebar.activateSearchResult(target);
            compare(app.section, "interfaces-routes", "a stale result must not open a disabled control");
            compare(app.statusLine, app.tr("navigation-search.setting-unavailable", "This setting is unavailable in the current state."));
        }

        function test_browser_history_setting_opens_cache_and_focuses_the_control() {
            openResult("setting.diag.cache.auto-seed-label");
            compare(app.section, "cache");
            tryVerify(function() {
                var target = findItem(app.contentItem, function(item) {
                    return item.searchTargetId === "setting.diag.cache.auto-seed-label";
                });
                return target && target.activeFocus;
            }, 10000, "the cache setting receives focus after loading");
        }

        function test_late_setting_load_does_not_steal_an_intervening_focus() {
            openResult("setting.settings.field.show-notifications");
            compare(app.section, "settings");
            var previous = Qt.createQmlObject('import QtQuick; import QtQuick.Controls; TextField { width: 120; height: 30 }', app.contentItem);
            previous.forceActiveFocus();
            wait(1500);
            verify(previous.activeFocus, "the user's later focus wins over a pending search request");
            previous.destroy();
        }

        function test_search_reports_unavailable_when_scroll_layout_never_settles() {
            var id = "setting.settings.field.show-notifications";
            openResult(id);
            var target = null;
            tryVerify(function() {
                target = findItem(app.contentItem, function(item) { return item.searchTargetId === id; });
                return target && target.activeFocus;
            }, 10000, "the target is focusable when the normal layout is ready");
            var viewport = target.parent;
            while (viewport && (viewport.flickableDirection === undefined || viewport.contentItem === undefined))
                viewport = viewport.parent;
            verify(viewport !== null, "the target belongs to the scrolling viewport");

            var previous = createTemporaryQmlObject('import QtQuick; FocusScope { width: 120; height: 30 }', app.contentItem);
            previous.forceActiveFocus();
            compare(app.activeFocusItem, previous);
            viewport.contentHeight = 1;
            verify(target.mapToItem(viewport.contentItem, 0, 0).y + target.height > viewport.contentHeight);
            app.statusLine = "";
            app.settingsFocusRequest = {
                id: id,
                context: { search: true, category: "notifications", focusOrigin: previous },
                serial: app.settingsFocusRequest.serial + 1
            };
            tryVerify(function() { return app.statusLine !== "" || target.activeFocus; }, 10000,
                      "the pending request reaches its retry limit");
            compare(app.statusLine, app.tr("navigation-search.setting-unavailable", "This setting is unavailable in the current state."));
            compare(app.activeFocusItem, previous, "an offscreen target cannot take focus at the retry limit");
            compare(viewport.contentHeight, 1, "the simulated layout is still unresolved");
        }

        function test_late_cache_load_does_not_steal_an_intervening_focus() {
            openResult("setting.diag.cache.auto-seed-label");
            compare(app.section, "cache");
            var previous = Qt.createQmlObject('import QtQuick; import QtQuick.Controls; TextField { width: 120; height: 30 }', app.contentItem);
            previous.forceActiveFocus();
            wait(1500);
            verify(previous.activeFocus, "a newer focus wins over pending cache navigation");
            previous.destroy();
        }

        function test_notice_delegates_keep_distinct_stable_targets() {
            openResult("section.settings-notifications");
            var backlog = null;
            var external = null;
            tryVerify(function() {
                backlog = findItem(app.contentItem, function(item) {
                    return item.searchTargetId === "setting.notifications.block-notice.backlog.title";
                });
                external = findItem(app.contentItem, function(item) {
                    return item.searchTargetId === "setting.tray.external-address.title";
                });
                return backlog && external;
            }, 10000, "both actual notification delegates exist");
            verify(backlog !== external, "different notification slugs must not select one row");
            compare(backlog.searchTargetId, "setting.notifications.block-notice.backlog.title");
            compare(external.searchTargetId, "setting.tray.external-address.title");
        }

        function test_protocol_delegates_keep_distinct_stable_targets() {
            openResult("setting.leak-protection");
            var panel = null;
            tryVerify(function() {
                panel = findItem(app.contentItem, function(item) { return typeof item._focusTarget === "function"; });
                return panel !== null;
            }, 10000);
            app.updatePrefs({ routingDetailedMode: true });
            panel.leakProtection = "everything";
            var tcp = null;
            var udp = null;
            tryVerify(function() {
                tcp = findItem(panel, function(item) { return item.searchTargetId === "setting.settings.routing.kill-switch.protocols.tcp"; });
                udp = findItem(panel, function(item) { return item.searchTargetId === "setting.settings.routing.kill-switch.protocols.udp"; });
                return tcp && udp;
            }, 10000, "both actual protocol delegates exist");
            verify(tcp !== udp, "different protocol slugs must not select one checkbox");
            compare(tcp.searchTargetId, "setting.settings.routing.kill-switch.protocols.tcp");
            compare(udp.searchTargetId, "setting.settings.routing.kill-switch.protocols.udp");
            verify(udp.visible && udp.enabled, "UDP fixture must be visible/enabled: visible=" + udp.visible + ", enabled=" + udp.enabled + ", detailed=" + panel.detailedModeOn + ", offered=" + panel.offered + ", leak=" + panel.leakEffective);
            openResult("setting.settings.routing.kill-switch.protocols.udp");
            tryVerify(function() { return udp.activeFocus; }, 5000,
                      "search focuses UDP, not an adjacent protocol");
            verify(!tcp.activeFocus, "the neighbouring TCP checkbox stays unfocused");
        }

        function test_strict_search_scrolls_the_checkbox_into_view() {
            openResult("setting.leak-protection");
            var panel = null;
            tryVerify(function() {
                panel = findItem(app.contentItem, function(item) { return typeof item._focusTarget === "function"; });
                return panel !== null;
            }, 10000);
            app.updatePrefs({ routingDetailedMode: true });
            panel.leakProtection = "everything";
            var target = null;
            tryVerify(function() {
                target = findItem(panel, function(item) { return item.searchTargetId === "setting.settings.routing.kill-switch.shared-strict-label"; });
                return target && target.visible && target.enabled;
            }, 10000, "strict protection checkbox exists and is available");
            openResult("section.interfaces");
            app.localeCatalog = { ru: {
                "settings.routing.kill-switch.shared-strict-label": testSettings.locale.settings.routing["kill-switch"]["shared-strict-label"],
                "navigation-search.aliases-strict-protection": testSettings.locale["navigation-search"]["aliases-strict-protection"]
            } };
            app.currentLanguage = "ru";
            var sidebar = findItem(app.contentItem, function(item) { return typeof item.searchMatches === "function"; });
            var search = findItem(sidebar, function(item) { return typeof item.placeholderText === "string"; });
            search.text = "строго без исключений";
            var match = sidebar.searchMatches().filter(function(item) {
                return item.id === "setting.settings.routing.kill-switch.shared-strict-label";
            })[0];
            verify(match !== undefined, "the user's exact search finds the strict checkbox");
            sidebar.activateSearchResult(match);
            tryVerify(function() { return target.activeFocus; }, 10000, "the exact checkbox receives focus");
            var viewport = target.parent;
            while (viewport && (viewport.flickableDirection === undefined || viewport.contentItem === undefined))
                viewport = viewport.parent;
            verify(viewport !== null, "the checkbox has a scrolling viewport");
            tryVerify(function() {
                var point = target.mapToItem(viewport, 0, 0);
                return point.y >= 0 && point.y + target.height <= viewport.height;
            }, 5000, "the checkbox itself must be inside the visible viewport");
            compare(app.searchHighlightTarget, target, "the found checkbox, not its surrounding group, is highlighted");
        }

        function test_dns_search_reveals_the_target_from_a_cold_settings_page_data() {
            return [
                { tag: "compatibility", leaf: "dns-compatibility", key: "title",
                  id: "setting.settings.routing.dns-compatibility.title",
                  target: "setting.settings.routing.dns-compatibility.title" },
                { tag: "blocking-automatic", leaf: "doh-lockdown", key: "label",
                  id: "setting.settings.routing.doh-lockdown.label",
                  target: "setting.settings.routing.doh-lockdown.auto-label" },
                { tag: "blocking-manual", leaf: "doh-lockdown", key: "label",
                  id: "setting.settings.routing.doh-lockdown.label",
                  target: "setting.settings.routing.doh-lockdown.label", manual: true },
            ];
        }

        function test_dns_search_reveals_the_target_from_a_cold_settings_page(data) {
            if (data.manual) {
                app.updatePrefs({ serviceBackedMirrorJson: JSON.stringify({
                    "route-policy": { "doh-lockdown-auto": false }
                }) });
            }
            var title = testSettings.locale.settings.routing[data.leaf][data.key];
            var strings = {};
            strings["settings.routing." + data.leaf + "." + data.key] = title;
            app.localeCatalog = { ru: strings };
            app.currentLanguage = "ru";
            var sidebar = findItem(app.contentItem, function(item) {
                return typeof item.searchMatches === "function";
            });
            verify(sidebar !== null);
            var search = findItem(sidebar, function(item) { return typeof item.placeholderText === "string"; });
            verify(search !== null);
            search.text = title;
            var match = sidebar.searchMatches().find(function(item) { return item.id === data.id; });
            verify(match !== undefined, "the displayed title must find its exact catalog result");
            sidebar.activateSearchResult(match);
            tryVerify(function() {
                return app.searchHighlightActive && app.searchHighlightTarget
                    && app.searchHighlightTarget.searchTargetId === data.target;
            }, 10000, "the target of the search must be highlighted");
            var target = app.searchHighlightTarget;
            var viewport = target.parent;
            while (viewport && (viewport.flickableDirection === undefined || viewport.contentItem === undefined))
                viewport = viewport.parent;
            verify(viewport !== null, "the result belongs to a settings viewport");
            var top = target.mapToItem(viewport, 0, 0).y;
            verify(top >= 0 && top < viewport.height, "the start of the target is inside the viewport");
        }

        function test_strict_search_accepts_words_without_punctuation() {
            app.localeCatalog = { ru: {
                "settings.routing.kill-switch.shared-strict-label": testSettings.locale.settings.routing["kill-switch"]["shared-strict-label"],
                "navigation-search.aliases-strict-protection": testSettings.locale["navigation-search"]["aliases-strict-protection"]
            } };
            app.currentLanguage = "ru";
            var sidebar = findItem(app.contentItem, function(item) { return typeof item.searchMatches === "function"; });
            var search = findItem(sidebar, function(item) { return typeof item.placeholderText === "string"; });
            search.text = "строго без исключений";
            verify(sidebar.searchMatches().some(function(item) {
                return item.id === "setting.settings.routing.kill-switch.shared-strict-label";
            }), "the user's search must find the strict checkbox despite punctuation");
        }

        function test_search_focuses_vpn_gateway_program() {
            openResult("action.vpn-gateway-helper");
            tryVerify(function() {
                var item = findItem(app.contentItem, function(control) {
                    return control.searchTargetId === "action.vpn-gateway-helper";
                });
                return item && item.activeFocus;
            }, 5000, "search opens the gateway form and focuses its program selector");
        }

        function test_search_opens_the_existing_about_window() {
            openResult("action.about");
            tryVerify(function() { return app.aboutWindow.visible; }, 5000,
                      "the normal About window opens from search");
            app.aboutWindow.close();
        }

        function test_search_opens_project_information_without_launching_a_browser() {
            openResult("action.project-information");
            tryVerify(function() { return app.aboutWindow.visible; }, 5000,
                      "project information opens in the existing About window");
            app.aboutWindow.close();
        }

        function test_search_opens_the_exact_license_tab() {
            openResult("action.license-eula");
            tryVerify(function() { return app.licenseWindow.visible; }, 5000,
                      "the existing license window opens for the agreement");
            compare(app.licenseWindow.activeTab, "eula");
            app.licenseWindow.close();
            openResult("action.license-third-party");
            tryVerify(function() { return app.licenseWindow.visible; }, 5000,
                      "the existing license window opens for third-party information");
            compare(app.licenseWindow.activeTab, "third-party");
            tryVerify(function() {
                var panel = findItem(app.licenseWindow.contentItem, function(item) {
                    return typeof item.reload === "function" && typeof item.errorText === "string";
                });
                return panel && (panel.loading || panel.loaded || panel.errorText.length > 0);
            }, 5000, "selecting the third-party tab starts its normal load");
            app.licenseWindow.close();
        }

        function test_emergency_script_search_requires_a_bundled_script_and_only_opens_its_location() {
            var sidebar = findItem(app.contentItem, function(item) {
                return typeof item.searchEntries === "function";
            });
            verify(sidebar !== null);
            var entry = sidebar.searchEntries().filter(function(item) {
                return item.id === "action.emergency-reset-script";
            })[0];
            verify(entry !== undefined, "the emergency recovery guidance is searchable");
            verify(!entry.available, "a missing packaged script must not be offered as available");
            app.context = Object.assign({}, app.context, {
                about: Object.assign({}, app.context.about || {}, {
                    resetScriptPath: "C:/NRR-SYNTHETIC/reset-network.ps1"
                })
            });
            entry = sidebar.searchEntries().filter(function(item) {
                return item.id === "action.emergency-reset-script";
            })[0];
            verify(entry.available, "a packaged script is available");
            sidebar.activateSearchResult(entry);
            tryVerify(function() { return app.licenseWindow.visible; }, 5000);
            compare(app.licenseWindow.activeTab, "eula");
            tryVerify(function() {
                return findItem(app.licenseWindow.contentItem, function(item) {
                    return item.text === "C:/NRR-SYNTHETIC/reset-network.ps1" && item.visible;
                }) !== null;
            }, 5000, "the existing script guidance is shown, without running it");
            app.licenseWindow.close();
        }

        function test_search_focuses_reset_action_without_activating_it() {
            openResult("action.full-reset");
            compare(app.section, "settings");
            tryVerify(function() {
                var target = findItem(app.contentItem, function(item) {
                    return item.searchTargetId === "action.full-reset";
                });
                return target && target.activeFocus;
            }, 10000, "the reset button receives focus");
            compare(app.searchHighlightTarget.searchTargetId, "action.full-reset", "the action is visibly highlighted");
            verify(!app.fullResetConfirmDialog.visible, "search does not activate reset");
        }

        function test_search_focuses_cache_action_without_invoking_it() {
            var catalog = app.context.searchCatalog;
            catalog.push({ id: "action.cache-clear-os", kind: "action", gui_section: "cache",
                surfaces: ["gui"], requires: [], title_key: "diag.cache.clear-os-dns-button",
                title_fallback: "Clear OS DNS cache", path_key: "", path_fallback: "",
                description_key: "", description_fallback: "", aliases_key: "", aliases_fallback: "" });
            openResult("action.cache-clear-os");
            compare(app.section, "cache");
            tryVerify(function() {
                var target = findItem(app.contentItem, function(item) { return item.searchTargetId === "action.cache-clear-os"; });
                return target && target.activeFocus;
            }, 10000, "the cache action receives focus");
            catalog.pop();
        }

        function test_empty_notification_center_is_unavailable_in_search() {
            var sidebar = findItem(app.contentItem, function(item) { return typeof item.searchEntries === "function"; });
            var target = sidebar.searchEntries().filter(function(entry) { return entry.id === "action.open-notification-center"; })[0];
            verify(target !== undefined, "notification center is indexed");
            if (app.notificationsController.notificationCount === 0) {
                verify(!target.available, "an empty notification center is not actionable");
                sidebar.activateSearchResult(target);
                verify(!app.notificationCenterPopup.visible, "the unavailable popup stays closed");
            }
        }

        function test_repeated_search_focuses_the_same_setting_again() {
            openResult("setting.leak-protection");
            var panel = null;
            tryVerify(function() {
                panel = findItem(app.contentItem, function(item) {
                    return typeof item._focusTarget === "function" && item._focusId === "leak-protection";
                });
                return panel !== null && panel._focusTarget("leak-protection").activeFocus;
            }, 10000);
            var firstSerial = app.settingsFocusRequest.serial;
            var sidebar = findItem(app.contentItem, function(item) { return typeof item.searchEntries === "function"; });
            var search = findItem(sidebar, function(item) { return typeof item.placeholderText === "string"; });
            verify(search !== null);
            search.forceActiveFocus();
            openResult("setting.leak-protection");
            verify(app.settingsFocusRequest.serial > firstSerial, "the repeated request gets a new identity");
            tryVerify(function() { return panel._focusTarget("leak-protection").activeFocus; }, 5000,
                      "the same setting is focused again");
        }

        function test_leaving_before_lazy_loading_does_not_steal_focus() {
            openResult("setting.leak-protection");
            openResult("section.interfaces");
            compare(app.section, "interfaces-routes");
            var previous = Qt.createQmlObject('import QtQuick; import QtQuick.Controls; TextField { width: 120; height: 30 }', app.contentItem);
            previous.forceActiveFocus();
            wait(1500);
            compare(app.section, "interfaces-routes");
            verify(previous.activeFocus, "a late settings load must not take focus away from the current section");
            previous.destroy();
        }

        function test_leaving_language_before_lazy_loading_does_not_steal_focus() {
            openResult("setting.language");
            openResult("section.interfaces");
            compare(app.section, "interfaces-routes");
            var previous = Qt.createQmlObject('import QtQuick; import QtQuick.Controls; TextField { width: 120; height: 30 }', app.contentItem);
            previous.forceActiveFocus();
            wait(1500);
            verify(previous.activeFocus, "a late language panel must not steal focus");
            previous.destroy();
        }

        function test_leaving_diagnostics_before_lazy_loading_does_not_steal_focus() {
            openResult("action.check-site");
            openResult("section.interfaces");
            compare(app.section, "interfaces-routes");
            var previous = Qt.createQmlObject('import QtQuick; import QtQuick.Controls; TextField { width: 120; height: 30 }', app.contentItem);
            previous.forceActiveFocus();
            wait(1500);
            verify(previous.activeFocus, "a late site check must not steal focus");
            previous.destroy();
        }

        function test_search_reaches_a_lazily_loaded_site_input() {
            compare(app.section, "interfaces-routes");
            openResult("action.check-site");
            compare(app.section, "diagnostics");
            var panel = null;
            tryVerify(function() {
                panel = findItem(app.contentItem, function(item) {
                    return typeof item.focusInput === "function" && typeof item.check === "function";
                });
                return panel !== null;
            }, 10000, "the deferred diagnostics section loads");
            tryVerify(function() {
                return app.activeFocusItem && app.activeFocusItem.parent
                    && findItem(panel, function(item) { return item === app.activeFocusItem; }) !== null;
            }, 5000, "the site input receives keyboard focus");
        }

        function test_cancelled_navigation_restores_the_search_and_query() {
            var sidebar = findItem(app.contentItem, function(item) { return typeof item.searchEntries === "function"; });
            var search = findItem(sidebar, function(item) {
                return typeof item.placeholderText === "string";
            });
            verify(search !== null);
            search.forceActiveFocus();
            search.text = "rules";
            app.setUnsavedChanges("settings", true);
            openResult("section.rules");
            tryVerify(function() { return app.unsavedChangesGuard.visible; }, 3000);
            app.unsavedChangesGuard.reject();
            tryVerify(function() { return search.activeFocus; }, 3000,
                      "cancelling navigation returns focus to search");
            compare(search.text, "rules", "the cancelled query is retained");
            compare(app.section, "interfaces-routes");
        }

        function test_add_rule_opens_the_real_dialog() {
            compare(app.section, "interfaces-routes");
            openResult("action.add-rule");
            compare(app.section, "rules");
            tryVerify(function() { return app.ruleDialog.visible; }, 5000,
                      "the add rule dialog is open");
            compare(app.editingRule, -1, "the dialog is in add mode");
        }

        function test_add_rule_does_not_bypass_unsaved_changes() {
            app.setUnsavedChanges("settings", true);
            openResult("action.add-rule");
            tryVerify(function() { return app.unsavedChangesGuard.visible; }, 3000);
            compare(app.section, "interfaces-routes");
            verify(!app.ruleDialog.visible);
            app.unsavedChangesGuard.reject();
            wait(100);
            compare(app.section, "interfaces-routes", "cancelling keeps the current page");
            verify(!app.ruleDialog.visible, "cancelling must not open a rule dialog");
        }

        function test_add_rule_rechecks_the_administrator_lock_after_prompt() {
            app.setUnsavedChanges("settings", true);
            openResult("action.add-rule");
            tryVerify(function() { return app.unsavedChangesGuard.visible; }, 3000);
            app.allowUserRuleEdits = false;
            verify(app.ruleEditsLocked);
            var discard = findItem(app.unsavedChangesGuard.contentItem, function(item) {
                return item.text === app.tr("unsaved-changes.action.discard", "Discard changes")
                    && typeof item.clicked === "function";
            });
            verify(discard !== null, "the guard offers the discard action");
            discard.clicked();
            wait(100);
            verify(!app.ruleDialog.visible, "a newly locked rules list must not open an editor");
            compare(app.statusLine, app.tr("errors.rules-locked", "Your administrator manages the routing rules on this computer, so they cannot be changed here."));
        }

        function test_rules_permission_is_read_without_the_full_stability_settings() {
            app.platformProfile = { os: "linux", supports: { serviceStabilityConfig: false } };
            fixture.nrrNativeBridge = rulePermissionBridge;
            verify(!app.serviceStabilitySupported);
            app.refreshRuleEditPermission();
            app.rpc.handleRpcResponse("rule-permission", true, { "allow-user-rule-edits": false }, "", "");
            verify(app.ruleEditsLocked, "the service's lock must apply on Linux");

            app.refreshRuleEditPermission();
            app.rpc.handleRpcResponse("rule-permission", false, {}, "unimplemented", "");
            verify(app.ruleEditsLocked, "an unavailable read must preserve the last known lock");
        }

        function test_first_run_does_not_preselect_another_countrys_rule_set() {
            fixture.nrrNativeBridge = bundledRulesBridge;
            var wizard = app.firstRunWindow;
            wizard.show();
            wizard.step = 2;
            var alternate = findItem(wizard.contentItem, function(item) {
                return item.visible && item.accessibleLabel === app.tr(
                    "dialog.first-run-wizard.other-countries", "Rule set of another country");
            });
            verify(alternate !== null, "the alternative selector is visible");
            compare(alternate.count, 1, "the alternative rule set is available");
            compare(alternate.currentIndex, -1, "the catalog must start without a selection");
            var choose = findItem(alternate.parent, function(item) {
                return item.visible && item.text === app.tr("action.choose", "Choose");
            });
            verify(choose !== null, "the alternative selector has an explicit confirmation button");
            verify(!choose.enabled, "an empty selection cannot be applied");
            alternate.currentIndex = 0;
            compare(wizard.chosenStart, null, "selecting a row does not choose starting rules");
            verify(choose.enabled, "a selected row can be confirmed");
            choose.clicked();
            verify(wizard.chosenStart !== null, "the confirmation chooses the selected set");
            compare(wizard.chosenStart.key, "pack:ru/osnovnoy-i-zarubezh");

            wizard.hide();
            wizard.show();
            wizard.step = 2;
            compare(alternate.currentIndex, -1, "a reopened wizard requires a new selection");
            verify(!choose.enabled, "reopening disables confirmation again");
            compare(wizard.chosenStart, null, "reopening discards the previous run's choice");
        }

        function test_language_settings_controls_are_searchable_and_focusable() {
            openResult("setting.language");
            var group = null;
            tryVerify(function() {
                group = findItem(app.contentItem, function(item) {
                    return item.objectName === "search-language-settings";
                });
                return group !== null;
            }, 10000, "the application settings group loads asynchronously");
            var registered = {};
            var entries = app.context.searchCatalog || [];
            for (var i = 0; i < entries.length; i++)
                if (entries[i].surfaces.indexOf("gui") >= 0) registered[entries[i].id] = true;
            var controls = [];
            function collect(item) {
                if (!item) return;
                var role = item.Accessible.role;
                if (item.checkable === true
                        || role === Accessible.CheckBox || role === Accessible.RadioButton
                        || role === Accessible.ComboBox || role === Accessible.SpinBox
                        || role === Accessible.EditableText || role === Accessible.Slider) {
                    controls.push(item);
                    return;
                }
                var children = item.children || [];
                for (var j = 0; j < children.length; j++) collect(children[j]);
            }
            collect(group);
            verify(controls.length > 0, "the test must actually find the language control");
            var seenTargets = {};
            for (var j = 0; j < controls.length; j++) {
                var target = controls[j].searchTargetId;
                verify(typeof target === "string" && target.length > 0,
                       "a setting control was added without a search target");
                verify(registered[target] === true, "setting " + target + " is absent from the catalog");
                verify(seenTargets[target] !== true, "duplicate search target in language settings: " + target);
                seenTargets[target] = true;
            }
            tryVerify(function() { return controls[0].activeFocus; }, 5000,
                      "the language picker receives keyboard focus");
            var sidebar = findItem(app.contentItem, function(item) {
                return typeof item.searchEntries === "function";
            });
            app.localeCatalog = {
                en: { "settings.group.language": "Language" },
                ru: { "settings.group.language": "Язык" }
            };
            function languageTitle() {
                var rows = sidebar.searchEntries();
                for (var k = 0; k < rows.length; k++)
                    if (rows[k].id === "setting.language") return rows[k].title;
                return "";
            }
            app.currentLanguage = "en";
            compare(languageTitle(), "Language");
            app.currentLanguage = "ru";
            compare(languageTitle(), "Язык", "search follows a language change immediately");
        }
    }
}
