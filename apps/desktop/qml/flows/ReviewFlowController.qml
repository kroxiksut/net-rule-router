import QtQuick 2.15
import "../lib/pure.js" as Pure
import "../lib/rules.js" as Rules

// Non-visual controller owning the rules review/activation flow: the
// unsaved-changes apply guard, the dry-run -> ReviewDiffDialog -> activate flow
// for rules-update, reset-to-baseline, the retry path, and the session
// elevation broker probes/revoke. Extracted from Main.qml (thin-shell rule).
// The shell keeps the shared review STATE (`pendingReviewState`,
// `_activeReviewKind`, `_brokerSessionElevated`, `_guardRulesResume`) and the
// rules-model helper `_buildRulesJsonFromModel`, reached via `root`. Sibling
// controllers are reached as `root.presetImportController` (retry dispatch) and
// `root.driftController` (post-activate baseline recapture). Main.qml
// instantiates one and exposes it as `root.reviewFlowController`; RulesSection /
// NavigationSidebar / DriftController drive it through that handle. The
// rules-update dry-run and confirm go through `submitter`, other RPC through
// `root.rpc`; `nrrNativeBridge` is a global context property (bare).
QtObject {
    id: reviewFlowController
    property var root

    /// The dry-run / confirm half, shared with the tray (`RulesSubmitter`).
    property var submitter: RulesSubmitter {
        rpc: reviewFlowController.root ? reviewFlowController.root.rpc : null
        baseRevision: reviewFlowController.root ? reviewFlowController.root.rulesBaseRevision : null
        onBaseRevisionMoved: function(base) {
            if (reviewFlowController.root) reviewFlowController.root.rulesBaseRevision = base
        }
    }

    /// `origin` names the CALLER, and it travels all the way to the service as
    /// part of the correlation id. Three paths reach this function — the footer
    /// Apply, a section's save callback, and the resume after a reconnect — and
    /// until they were named a duplicate cycle in the log could not be traced
    /// back to whichever of them fired it.
    function _guardApplyRules(onDone, origin) {
        var resume = (typeof onDone === "function") ? onDone : null
        // One apply CYCLE at a time, not one preview at a time. The in-flight
        // flag on the transport clears when the dry-run answers — before the
        // review dialog even opens — so anything that starts a cycle from that
        // point on used to sail straight past it and the user got a second
        // review window for one click.
        if (root._guardRulesInFlight) {
            console.log("review-flow: an apply cycle is already in flight, ignoring start from",
                        String(origin || "unnamed"))
            if (resume) resume(false)
            return
        }
        root._guardRulesInFlight = true
        root._guardRulesResume = resume
        var rulesJson = root._buildRulesJsonFromModel()
        if (!rulesJson) {
            // Serializer failed (already reported by the shell) — release
            // the guard so the calling flow doesn't hang half-started.
            _resolveGuardRulesApply(false)
            return
        }
        var contentHash = submitter.contentHash(rulesJson)
        var backendKind = String(root.backendStatus ? root.backendStatus.kind || "" : "")
        if (backendKind !== "connected") {
            // Nothing can be activated while the service is down, but the
            // user's edits must not be held hostage to it: save them to their
            // rules files (which needs no service) and let the navigation
            // through. Refusing to navigate was a dead end — the same dialog
            // that offered to save was unreachable from here.
            // A table that never loaded the rules is neither saved nor kept
            // as the set to apply: it would replace them with the edits alone.
            if (root.boundFilesController.tableMissesBoundRules()) {
                root.setStatus(
                    root.tr("status.rules-not-loaded-not-saved-short",
                        "Rules not loaded — nothing saved"),
                    root.tr("status.rules-not-loaded-not-saved",
                        "Your rules file was not loaded, so nothing was saved over it. Load your rules first, then save."))
                _resolveGuardRulesApply(false)
                return
            }
            root.setStatus(
                root.tr("status.rules-saved-service-stopped-short",
                    "Service stopped — saving to your rules file"),
                root.tr("status.rules-saved-service-stopped",
                    "The service is not running, so the rules were not applied — saving them to your rules file instead."))
            root.boundFilesController.saveRulesToFiles(true, function(ok) {
                if (ok) {
                    // Remember the work for the post-connect offer, then say
                    // plainly what did and did not happen: the file is up to
                    // date, the service is not, and "Apply" stays lit because
                    // of the second half — not because the save failed.
                    root._parkPendingApply(contentHash,
                        root.rulesModel ? root.rulesModel.count : 0)
                    root.setStatus(
                        root.tr("status.rules-saved-not-applied-short",
                            "Saved to your rules file — not applied yet"),
                        root.tr("status.rules-saved-not-applied",
                            "Rules saved to your rules file. The service is stopped, so they are "
                            + "not applied yet — Apply stays available until it starts."))
                }
                _resolveGuardRulesApply(ok)
            })
            return
        }
        startRulesReviewFlow(rulesJson, contentHash, false,
                             "apply-guard:" + String(origin || "unnamed"))
    }
    function _resolveGuardRulesApply(ok) {
        var cb = root._guardRulesResume
        root._guardRulesResume = null
        // Released here and nowhere else: every abort path in this flow already
        // funnels through this function, including the dialog's own dismissal.
        root._guardRulesInFlight = false
        if (typeof cb === "function") cb(!!ok)
    }

    /// Apply the table as it stands with no review dialog — for a rule the
    /// user already confirmed elsewhere (added from the tray). Same one-cycle
    /// guard as `_guardApplyRules`, and a success runs the same completion as
    /// a reviewed apply. A failure leaves the table dirty, so the ordinary
    /// Apply can retry it. `expect` is the diff the caller made (see
    /// `RulesSubmitter.applyNow`); anything else goes to review instead.
    /// `onDone(ok)`.
    function applyWithoutReview(origin, onDone, expect) {
        var resume = (typeof onDone === "function") ? onDone : null
        if (root._guardRulesInFlight || root.rpc.longCallInFlight) {
            console.log("review-flow: an apply cycle is already in flight, ignoring start from",
                        String(origin || "unnamed"))
            if (resume) resume(false)
            return
        }
        var rulesJson = root._buildRulesJsonFromModel()
        if (!rulesJson) {
            if (resume) resume(false)
            return
        }
        root._guardRulesInFlight = true
        root._guardRulesResume = resume
        var activation = _activationContext(false, false)
        submitter.applyNow(rulesJson, "apply-direct:" + String(origin || "unnamed"),
            expect || null,
            function(ok, r) {
                if (!ok) {
                    console.log("review-flow: direct apply failed:", r.reason, r.code, r.failure)
                    var moved = r.refusal ? r.refusal.code : r.failure
                    if (_offerMergeIfChangedElsewhere(moved)) {
                        _resolveGuardRulesApply(false)
                        return
                    }
                    // The tray's wording sends the user here; this is here.
                    root.statusLine = String(r.reason || "") === "unexpected-diff"
                        ? root.tr("status.rules-apply-unexpected-diff-here",
                            "Not applied: the change would also affect other rules. Press Apply to review it.")
                        : submitter.describeFailure(r, root.tr)
                    _resolveGuardRulesApply(false)
                    return
                }
                // The completion reads the applied request from here (the
                // admin-baseline branch); this one never is.
                root.pendingReviewState = {
                    rulesJson: r.state.rulesJson,
                    contentHash: r.state.contentHash,
                    correlationId: r.state.correlationId,
                    summary: r.summary,
                    confirmationToken: "",
                    adminBaseline: false,
                    baseRevision: r.state.baseRevision
                }
                _completeRulesActivation(r.payload, r.appliedBase, activation)
            }, true /* deferBaseRevision */)
    }


    /// Entry point for sections (RulesSection's Save button). Kicks
    /// off the dry-run pass; the rpcResponse callback opens
    /// ReviewDiffDialog.
    /// `baseRevision`, when given, is what `rulesJson` was built on instead of
    /// the table's own base (a merge onto the rules now in force).
    function startRulesReviewFlow(rulesJson, contentHash, adminBaseline, origin, baseRevision) {
        if (!root.bridgeAvailable) {
            console.log("review-flow: bridge unavailable, aborting")
            _resolveGuardRulesApply(false)
            return
        }
        // One review at a time. A preview derives the whole per-SID filter plan
        // and the client holds ONE request in flight, so a second start does not
        // race the first — it queues behind it and doubles the wait the user is
        // already staring at. A hardware run recorded two identical previews
        // 1.8 s apart: 18.9 s + 8.8 s for one save.
        if (root.rpc.longCallInFlight) {
            console.log("review-flow: already in flight, ignoring start from",
                        String(origin || "unnamed"))
            _resolveGuardRulesApply(false)
            return
        }
        // A merge's file versions belong to that review alone: any other one
        // must not take them, or its follow-up write would replace the files
        // with rules that never included them.
        if (origin !== "drift-merge" && origin !== "edits-merge") _forgetMergeInFlight()
        var startedAtMs = Date.now()
        // The origin travels on the wire (`correlation_id` in the service log),
        // so the next duplicate names its own caller instead of leaving us to
        // guess which of six paths fired it.
        var opts = { origin: origin, adminBaseline: adminBaseline, contentHash: contentHash }
        if (baseRevision !== undefined) opts.baseRevision = baseRevision
        var sent = submitter.dryRun(rulesJson, opts, function(ok, r) {
            if (!ok) {
                console.log("review-flow: dry-run failed:", r.code, r.message)
                _forgetMergeInFlight()
                // Release the guard without navigating.
                _resolveGuardRulesApply(false)
                return
            }
            // An apply landed while this review was in flight — it describes a
            // revision that is already history.
            if (root.reviewIsSuperseded(startedAtMs)) {
                root.announceReviewSuperseded()
                _resolveGuardRulesApply(false)
                return
            }
            var summary = r.summary
            var token = r.token
            // A refused preview has an empty diff; say why, or it reads as
            // "nothing to apply".
            if (r.refusal) {
                _resolveGuardRulesApply(false)
                if (!_offerMergeIfChangedElsewhere(r.refusal.code))
                    root.statusLine = submitter.describeFailure(r, root.tr)
                return
            }
            // Nothing changed vs the active
            // revision: don't open an empty review dialog, tell the user
            // plainly there's nothing to apply and release the guard.
            if (r.empty) {
                root.showNotice(
                    root.tr("dialog.nothing-to-apply.title", "Nothing to apply"),
                    root.tr("dialog.nothing-to-apply.body",
                        "Nothing to apply: the rules on screen are already in use."))
                _resolveGuardRulesApply(false)
                return
            }
            root.pendingReviewState = Object.assign({}, root.pendingReviewState, {
                summary: summary,
                confirmationToken: token
            })
            root.reviewDiffDialog.summary = summary
            // A normal per-principal rules edit is
            // `user-scoped-mutation` (non-elevated): no admin banner.
            // An admin "set baseline" edit IS elevated
            // (`mutation-request`), so for that path we DO surface the
            // elevation banner (broker prompts one UAC).
            root.reviewDiffDialog.lacksElevation = adminBaseline ? !_isElevatedClient() : false
            root.reviewDiffDialog.sessionElevated = adminBaseline ? root._brokerSessionElevated : false
            // Ensure the standard review flow doesn't
            // inherit a stale `readOnly: true` from a previous preview-
            // mode open by `_openPendingApplyPreview`.
            root.reviewDiffDialog.readOnly = false
            root.reviewDiffDialog.open()
        })
        if (sent === null) {
            console.log("review-flow: dry-run could not be sent, aborting")
            _resolveGuardRulesApply(false)
            return
        }
        // Set right after sending: the answer is asynchronous, so it always
        // finds this state in place.
        root.pendingReviewState = {
            rulesJson: sent.rulesJson,
            contentHash: sent.contentHash,
            correlationId: sent.correlationId,
            summary: null,
            confirmationToken: "",
            adminBaseline: sent.adminBaseline,
            baseRevision: sent.baseRevision
        }
        root._activeReviewKind = "rules-update"
    }


    /// Sidebar "Revoke admin approval" action.
    /// Retires the live elevation broker (its elevated process exits) so the
    /// next privileged change prompts UAC again, and resets the session flag
    /// (hides the control + reverts the review banner). For the admin-hands-
    /// machine-to-user case. No-op-safe when the bridge isn't wired.
    function revokeAdminApproval() {
        if (typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                && typeof nrrNativeBridge.rpcBrokerRevoke === "function") {
            var corr = nrrNativeBridge.rpcBrokerRevoke()
            root.rpc.registerRpcCallback(corr, function(ok, p, code, msg) {
                if (!ok) console.log("broker-revoke failed:", code, msg)
            })
        }
        // The GUI no longer holds an elevated session from its POV regardless
        // of the round-trip result — reset so the next change re-prompts.
        root._brokerSessionElevated = false
        root.statusLine = root.tr("status.admin-revoked",
            "Administrator approval revoked. The next change will ask for approval again.")
    }

    function _isElevatedClient() {
        if (!root.bridgeAvailable
                || typeof nrrNativeBridge === "undefined"
                || nrrNativeBridge === null
                || typeof nrrNativeBridge.isElevated !== "function") {
            return true
        }
        return !!nrrNativeBridge.isElevated()
    }

    /// Called by ConfirmActivateDialog. Submits the cached payload
    /// with the cached token; the activate response (Completed or
    /// Failed) lands on the same callback.
    // True when this GUI process runs elevated (admin).
    // Mutations (apply / clear / preset-import) require an elevated client;
    // the service rejects a non-elevated one with Forbidden. We PRE-CHECK so a
    // non-admin user gets a clear "needs administrator" prompt instead of the
    // doomed submit — which currently surfaces as a misleading "service
    // unavailable" because the Forbidden response races the connection teardown
    // in the transport layer. `isCurrentProcessElevated` is a host Q_INVOKABLE.
    function _isAppElevated() {
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.isElevated !== "function") {
            return true   // can't determine → don't block; let the call proceed
        }
        return !!nrrNativeBridge.isElevated()
    }
    /// Gate a mutation on elevation. **Always allows the submit now**
    /// (session elevation broker).
    ///
    /// Previously this pre-checked `isElevated()` and, for a non-admin GUI,
    /// opened `adminRequiredDialog` and ABORTED before sending — so the
    /// privileged mutation never reached the service, never got `Forbidden`,
    /// and the launcher's transparent-elevation path never ran (the user saw
    /// "needs administrator" and NO UAC prompt at all). The launcher now
    /// relays a `Forbidden` mutation through a long-lived elevated broker
    /// (one UAC per session, reused afterwards). So we MUST let the submit
    /// proceed: it reaches the service, returns `Forbidden`, and the
    /// dispatcher elevates via the broker. A declined UAC comes back as the
    /// `uac-declined` code, handled in each activation callback.
    function _guardMutationElevation() {
        return true
    }

    function _executeRulesActivation(token) {
        if (!root.bridgeAvailable) return
        if (!_guardMutationElevation()) return
        // The confirm carries the admin-baseline flag of the preview, so the
        // client emits the elevated `mutation-request` class for it too.
        var activation = _activationContext(root._mergeApplyPendingWrite, !!root.pendingReviewState.adminBaseline)
        var sent = submitter.commit(root.pendingReviewState, token, function(ok, r) {
            if (ok) {
                _completeRulesActivation(r.payload, r.appliedBase, activation)
                return
            }
            var failure = r.failure
            var failureArgs = r.failureArgs
            if (r.incomplete) {
                _forgetMergeInFlight()
                _resolveGuardRulesApply(false)
                root._refreshRulesFromService({ silent: true, ifStale: true })
                root.refreshBackendStatus()
                root.statusLine = submitter.describeFailure(r, root.tr)
                return
            }
            if (failure !== "") {
                console.log("review-flow: activation refused:", failure)
                // Nothing was activated: the edits stay unsaved and the
                // bound files keep what is in force.
                _resolveGuardRulesApply(false)
                if (!_offerMergeIfChangedElsewhere(failure))
                    _announceRulesActivationFailed(failure, failureArgs)
                return
            }
            var code = r.code
            if (code === "confirmation-expired") {
                // Re-issue the dry-run; the dirty flag must stay
                // set because the user hasn't successfully confirmed
                // anything yet.
                root.reviewExpiredDialog.open()
                // Release the guard (without navigating); the
                // expired dialog drives the retry from here.
                _resolveGuardRulesApply(false)
                return
            }
            if (code === "uac-declined") {
                // The user dismissed the
                // one-time UAC prompt. Nothing was applied; keep the dirty
                // flag so they can simply click Apply again to retry.
                root.statusLine = submitter.describeFailure(r, root.tr)
                // Release the unsaved-changes guard (if it drove this
                // apply) without navigating; no-op for non-guard flows.
                _resolveGuardRulesApply(false)
                return
            }
            console.log("review-flow: activate failed:", code, r.message)
            // A `forbidden` here is the mutation gate (e.g. an
            // unacknowledged security alert), not missing rights: rules
            // commit as a non-elevated `user-scoped-mutation`.
            _announceRulesActivationFailed(code, null)
            // Release the guard without navigating on a
            // non-retryable failure (the error is shown in statusLine).
            _resolveGuardRulesApply(false)
        }, true /* deferBaseRevision */)
        if (!sent) {
            console.log("review-flow: activate could not be sent, aborting")
            _resolveGuardRulesApply(false)
        }
    }

    /// The apply was built on rules that have changed since: rather than only
    /// saying so, the merge review puts the edits on top of the rules now in
    /// force. `false` for any other refusal.
    function _offerMergeIfChangedElsewhere(code) {
        if (String(code || "") !== "rules-changed-elsewhere" || !root.driftController) return false
        root.statusLine = root.tr("status.rules-changed-elsewhere-merge",
            "Your rules were changed elsewhere meanwhile. Review how your edits combine with them.")
        root.driftController.openMergeWithPendingEdits()
        return true
    }

    function _forgetMergeInFlight() {
        root._mergeApplyPendingWrite = false
    }

    function _activationContext(merge, adminBaseline) {
        return {
            merge: merge,
            adminBaseline: adminBaseline,
            editGeneration: root._rulesLocalEditGeneration,
            navigationGeneration: root._rulesNavigationReadGeneration,
            listRequest: root._rulesListRequest,
            files: _boundFilePaths()
        }
    }

    function _boundFilePaths() {
        return JSON.stringify([root.prefs.lastSavedPathPrimary, root.prefs.lastSavedPathSecondary])
    }

    // `args` are this refusal's own values; null words it by its code alone.
    function _announceRulesActivationFailed(code, args) {
        _forgetMergeInFlight()
        root.statusLine = submitter.describeFailure(
            { failure: String(code || "unknown"), failureArgs: args || null }, root.tr)
    }

    function _completeRulesActivation(p, appliedBase, activation) {
        console.log("review-flow: activate completed:", JSON.stringify(p))
        root._lastRulesActivationMs = Date.now()
        if (activation.merge) _forgetMergeInFlight()
        // A second review raised BEFORE this one landed now describes a
        // revision that no longer exists: its diff renders empty and its
        // token dies on "revision-status-mismatch". One activation, one
        // live review — take the stale one down here.
        if (root.reviewDiffDialog && root.reviewDiffDialog.opened) {
            root.reviewDiffDialog.close()
        }
        if (activation.adminBaseline) {
            // Admin baseline edit succeeded.
            root.statusLine = root.tr("status.baseline-activate-completed",
                "Baseline rules updated for all users on this computer.")
            // An elevated mutation: the broker says whether its session lives on.
            if (!_isAppElevated()) root.refreshBackendStatus()
        } else {
            root.statusLine = root.tr("status.rules-activate-completed",
                "Rules activated.")
        }
        if (activation.editGeneration !== root._rulesLocalEditGeneration) {
            // The acknowledgement refers to the submitted rules, and the
            // editor now holds a newer draft.
            _resolveGuardRulesApply(false)
        } else if (activation.merge || (!activation.adminBaseline && appliedBase)) {
            _reloadAndExportAppliedRules(appliedBase, activation)
        } else if (activation.navigationGeneration !== root._rulesNavigationReadGeneration
                   || activation.listRequest !== root._rulesListRequest
                   || activation.files !== _boundFilePaths()) {
            _resolveGuardRulesApply(false)
        } else {
            root._captureRulesDirtyBaseline()
            root._serviceRuleCount = root.rulesModel ? root.rulesModel.count : 0
            if (!activation.adminBaseline) root._offlineRulesPendingPush = false
            // A rule deleted and applied takes its comment with it; the shared
            // baseline is not the user's own table.
            if (!activation.adminBaseline) root._gcSidecarCommentOrphans(true)
            root.boundFilesController._reconcileBoundFileDirty()
            var editorAtActivation = _exportFreshnessCheck()
            root.driftController._driftCaptureServiceBaseline()
            if (!activation.adminBaseline) _clearActivatedParkedChanges()
            root.boundFilesController._persistBoundFilesAfterApply(editorAtActivation, function() {
                Qt.callLater(function() {
                    if (editorAtActivation()) root._refreshRulesFromService({ silent: true })
                })
            })
            _resolveGuardRulesApply(true)
        }
        Qt.callLater(root.driftController._driftRecheckNow)
    }

    function _clearActivatedParkedChanges() {
        // Successful activation supersedes any
        // parked changeset. Clear sidecar so the post-connect
        // toast won't fire again on the next launch / reconnect.
        // Best-effort: log on failure but don't surface the error
        // (the activation itself already succeeded).
        if (typeof nrrNativeBridge !== "undefined"
                && nrrNativeBridge
                && typeof nrrNativeBridge.rpcSidecarPendingApplyClear === "function") {
            var clearCorr = nrrNativeBridge.rpcSidecarPendingApplyClear()
            root.rpc.registerRpcCallback(clearCorr, function(ok2, p2, c2, m2) {
                if (!ok2) console.log("pending-apply.clear failed:", c2, m2)
            })
        }
        // Same for the "changes made while the service was stopped" offer:
        // it stays open through "Preview" on purpose (a preview decides
        // nothing), so nothing took it down once the preview turned into an
        // apply — leaving the user with an offer whose "Apply all" then
        // finds no changes at all.
        if (root.offlineBacklogDialog && root.offlineBacklogDialog.opened) {
            root.offlineBacklogDialog.close()
        }
    }

    function _exportFreshnessCheck(isCurrent) {
        var revision = root.rulesBaseRevision
        var navigationGeneration = root._rulesNavigationReadGeneration
        var listRequest = root._rulesListRequest
        var editGeneration = root._rulesLocalEditGeneration
        var files = _boundFilePaths()
        var table = JSON.stringify(Rules.rebaseSnapshot(root.rulesModel))
        return function() {
            return (isCurrent ? isCurrent() : navigationGeneration === root._rulesNavigationReadGeneration)
                && listRequest === root._rulesListRequest && editGeneration === root._rulesLocalEditGeneration
                && root.rulesBaseRevision === revision && !root.rulesBulkLoading
                && !root.unsavedChangesRegistry["rules"]
                && files === _boundFilePaths()
                && table === JSON.stringify(Rules.rebaseSnapshot(root.rulesModel))
        }
    }

    function _reloadAndExportAppliedRules(appliedBase, activation) {
        if (!appliedBase) {
            _resolveGuardRulesApply(false)
            return
        }
        root._refreshRulesFromService({
            silent: true,
            expectedBaseRevision: appliedBase,
            applied: true,
            onComplete: function(ok, published, isCurrent) {
                if (!ok || !published || root.rulesBaseRevision !== appliedBase
                        || (isCurrent && !isCurrent())) {
                    _resolveGuardRulesApply(false)
                    return
                }
                var stillCurrent = _exportFreshnessCheck(isCurrent)
                _clearActivatedParkedChanges()
                _resolveGuardRulesApply(true)
                if (!stillCurrent() || activation.files !== _boundFilePaths()) return
                root.boundFilesController._persistBoundFilesAfterApply(stillCurrent)
                Qt.callLater(root.driftController._driftRecheckNow)
            }
        })
    }

    /// "Reset to baseline" dry-run. Discards this user's
    /// own per-SID rule customizations so the read-through resolves the
    /// shared baseline again. Two-phase like the rules apply: dry-run →
    /// review → confirm. When the user has no custom rules the dry-run
    /// reports a benign no-op and we show a notice instead of the confirm
    /// dialog. Non-elevated: the server scopes the reset to the caller's
    /// own SID, so a user can never reset the admin baseline.
    function startResetToBaselineFlow() {
        if (!root.bridgeAvailable) {
            console.log("reset-flow: bridge unavailable, aborting")
            return
        }
        var corr = Pure.newCorrelationId("reset-to-baseline")
        var payload = { "correlation-id": corr }
        root.pendingReviewState = {
            rulesJson: "",
            contentHash: "",
            correlationId: corr,
            summary: null,
            confirmationToken: ""
        }
        root._activeReviewKind = "rules-reset-to-baseline"
        var rpcCorr = nrrNativeBridge.rpcMutationSubmit(
            "rules-reset-to-baseline", payload, true /* dryRun */, "")
        root.rpc.registerLongRpcCallback(rpcCorr, function(ok, p, code, msg) {
            if (!ok) {
                _announceResetToBaselineFailed(code)
                return
            }
            var summary = (p && p["review-summary"]) || p || {}
            var token = (p && p["confirmation-token"]) || ""
            // No divergence → the preview's `requires-review` is false
            // ("already on baseline"). Nothing to discard: tell the user
            // plainly, skip the confirm dialog.
            if (!summary["requires-review"]) {
                root.showNotice(
                    root.tr("dialog.reset-baseline-noop.title", "Already on baseline"),
                    root.tr("dialog.reset-baseline-noop.body",
                        "You have no custom rules — the baseline rules are already in effect."))
                return
            }
            root.pendingReviewState = Object.assign({}, root.pendingReviewState, {
                summary: summary,
                confirmationToken: token
            })
            root.reviewDiffDialog.summary = summary
            // Reset is user-scoped (non-elevated) — no admin banner.
            root.reviewDiffDialog.lacksElevation = false
            root.reviewDiffDialog.sessionElevated = false
            root.reviewDiffDialog.readOnly = false
            root.reviewDiffDialog.open()
        })
    }

    /// Confirm path for "Reset to baseline". Routed here
    /// by `reviewDiffDialog.onApproved` when `_activeReviewKind` is
    /// `rules-reset-to-baseline`. The payload is empty (reset carries no
    /// content); the service clears the caller's revisions and recompiles.
    function _executeResetToBaselineActivation(token) {
        if (!root.bridgeAvailable) return
        var payload = { "correlation-id": root.pendingReviewState.correlationId }
        var rpcCorr = nrrNativeBridge.rpcMutationSubmit(
            "rules-reset-to-baseline", payload, false /* dryRun */, token)
        root.rpc.registerLongRpcCallback(rpcCorr, function(ok, p, code, msg) {
            if (!ok && code === "confirmation-expired") {
                root.reviewExpiredDialog.open()
                return
            }
            if (!ok) {
                console.log("reset-flow: activate failed:", code, msg)
                _announceResetToBaselineFailed(code)
                return
            }
            // Already on baseline is what a reset that took effect previews as.
            var settle = root.rpc.settleByPreview("rules-reset-to-baseline", payload,
                function(summary) { return !summary["requires-review"] })
            root.rpc.readMutationOutcome(p, settle, function(failure) {
                if (failure === "") {
                    _completeResetToBaseline(p)
                    return
                }
                if (failure === "applied-with-drift" || failure === "application-unconfirmed") {
                    root._refreshRulesFromService({ silent: true })
                    root.refreshBackendStatus()
                    root.statusLine = root.ipcErrorLabel(failure)
                    return
                }
                console.log("reset-flow: reset refused:", failure)
                _announceResetToBaselineFailed(failure)
            })
        })
    }

    function _announceResetToBaselineFailed(code) {
        root.statusLine = root.tr("status.reset-baseline-failed",
            "Could not reset to baseline: ") +
            ((typeof root.ipcErrorLabel === "function")
                ? root.ipcErrorLabel(String(code || "unknown"))
                : String(code || "unknown"))
    }

    function _completeResetToBaseline(p) {
        console.log("reset-flow: completed:", JSON.stringify(p))
        root.statusLine = root.tr("status.reset-baseline-completed",
            "Reset to baseline rules. Reloading the active rules...")
        // The reset changed the effective rules — pull the now-active
        // (baseline) rules into the table so the user sees them.
        if (typeof root.reloadActiveRulesFromService === "function") {
            root.reloadActiveRulesFromService()
        }
    }

    /// ReviewExpiredDialog → Compare again → run a fresh dry-run
    /// reusing the cached rules-json + content-hash. New
    /// correlation-id so the MutationsModel tracks the second
    /// attempt distinctly.
    function _retryReviewFlow() {
        if (root._activeReviewKind === "preset-import") {
            var state = root.pendingPresetImportState || {}
            // A both-routes import is re-issued as a both-routes import. Sent
            // through the single-route entry it arrived as `targetRoute:
            // "both"`, which that path does not understand, and `bytesB64` —
            // the PRIMARY file, kept for exactly this fallback — landed in
            // `secondary-bytes-b64`: the retry of a two-file import wrote the
            // primary file's rules onto the additional route.
            if (String(state.targetRoute) === "both") {
                root.presetImportController.startBothRoutesPresetImportReviewFlow(
                    state.primaryBytesB64,
                    state.secondaryBytesB64,
                    state.primaryPath,
                    state.secondaryPath,
                    { mode: state.mode, hydration: state.hydration, label: state.label })
            } else {
                root.presetImportController.startPresetImportReviewFlow(
                    state.targetRoute,
                    state.bytesB64,
                    state.sourcePath,
                    state.mode,
                    { hydration: state.hydration, label: state.label })
            }
        } else if (root._activeReviewKind === "rules-reset-to-baseline") {
            startResetToBaselineFlow()
        } else {
            // Preserve the admin-baseline intent on retry.
            startRulesReviewFlow(root.pendingReviewState.rulesJson,
                                 root.pendingReviewState.contentHash,
                                 root.pendingReviewState.adminBaseline,
                                 "review-retry")
        }
    }


}
