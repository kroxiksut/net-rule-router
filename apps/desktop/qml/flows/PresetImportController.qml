import QtQuick 2.15
import "../lib/pure.js" as Pure
import "../lib/rules.js" as Rules
import "../lib/plurals.js" as Plurals

// Non-visual controller owning the preset-import subsystem: canonical parse
// (via the launcher `preset.parse` RPC), the review-dialog decision apply,
// passthrough-section reclassify/persist, replace/merge into `rulesModel`, the
// offline fallback, and the online dry-run -> review -> activate flow (single
// route + both-routes). Extracted from Main.qml (thin-shell rule). The shell
// keeps the shared review STATE (`pendingPresetImportState`, `_activeReviewKind`,
// `_pendingPresetReview`, `_offlineRulesPendingPush`) and the general rules-model
// utilities (`_maxRuleNumericId`, `_renumberRuleIdsSequential`), reached via
// `root`. Main.qml instantiates one, injects itself as `root`, and exposes it as
// `root.presetImportController`; FirstRunWindow / LoadListWindow / RulesSection /
// PresetSettings drive `start*ReviewFlow` through it. RPC goes through `root.rpc`;
// `nrrNativeBridge` is a global QML context property, referenced bare.
QtObject {
    id: presetImportController
    property var root
    property var commentEditor: null

    // Bundled/shipped presets (repo `presets/` tree,
    // `configs/presets/builtin-demo/`) are READ-ONLY sources. A save-path
    // binding (`lastSavedPath*`) must never point inside them — that let a
    // country-preset import at first-run, or a Load from the bundled-tree
    // fallback in RulesSection, silently rebind "Save to file" onto a file
    // inside the app's own install/repo tree, so the user's edits landed
    // there instead of a file they own. Callers that are about to call
    // `updatePrefs({ lastSavedPath... })` after an import must gate the
    // call through this check first.
    // The test itself (including the "the user's own folder is never factory"
    // exception) lives in `window.isFactoryPresetPath` — one definition for the
    // three controllers that ask this question.
    function _isBundledPresetPath(path) {
        return root.isFactoryPresetPath(path)
    }

    /// Bind `lastSavedPath*` to the file(s) this import came from, for every
    /// route the import covered. Reading a file into the app IS a sync with
    /// it — the direction (load vs save) does not matter — so this runs on
    /// every terminal branch of an import, INCLUDING "Nothing to apply":
    /// skipping that branch leaves the Rules screen showing no source for a
    /// set the user had just loaded.
    ///
    /// Two prefs per route, with deliberately different semantics:
    ///   - `lastSavedPath*` — the SAVE-target binding. A bundled-tree path is
    ///     cleared rather than bound (a read-only source is not a save
    ///     target), and a stale pref from an earlier session must not survive
    ///     this import either way.
    ///   - `lastLoadedPath*` — display-only "where did these rules come
    ///     from". Always the REAL path, bundled tree included: hiding the
    ///     source of a shipped preset the user just loaded is a defect, not
    ///     safety (the write guards live on the save paths, not here).
    /// The just-loaded content matches the file on disk, so the per-route
    /// bound-file dirty flag resets too.
    ///
    /// `emitPrefs()` at the end: `updatePrefs` only mutates the in-memory
    /// object; without the explicit round-trip here, a crash or kill between
    /// import and exit (before the graceful-close round-trip runs) loses the
    /// binding.
    function _bindImportedSourcePaths(state) {
        if (!state) return
        // A hydration load is the app's own doing, not the user's: recording
        // its pick as `lastLoadedPath*` turned "what would load" into "what
        // the user loaded" — after the service took ownership of the rules,
        // the Source row kept naming a bundled set nobody chose. A hydration
        // of an already-remembered file loses nothing here: those paths are
        // on record already.
        if (state.hydration) return
        var bound = false
        function bind(route, path) {
            if (!path || String(path) === "") return
            var value = _isBundledPresetPath(path) ? "" : String(path)
            if (route === "primary") {
                root.commitPrefs({ lastSavedPathPrimary: value,
                                   lastLoadedPathPrimary: String(path) })
            } else {
                root.commitPrefs({ lastSavedPathSecondary: value,
                                   lastLoadedPathSecondary: String(path) })
            }
            bound = true
        }
        var target = String(state.targetRoute || "")
        if (target === "both") {
            bind("primary", state.primaryPath)
            bind("secondary", state.secondaryPath)
            root._filesSyncDirtyPrimary = false
            root._filesSyncDirtySecondary = false
        } else if (target === "primary") {
            bind("primary", state.sourcePath)
            root._filesSyncDirtyPrimary = false
        } else if (target === "secondary") {
            bind("secondary", state.sourcePath)
            root._filesSyncDirtySecondary = false
        }
        if (bound) root.emitPrefs()
    }

    // Async canonical-txt parser dispatched through the launcher's
    // `preset.parse` local RPC, backed by `nrr_shared::preset_parser` (Rust),
    // reachable via `nrrNativeBridge.rpcPresetParse`.
    //
    // `callback(result)` is called exactly once with:
    //   {
    //     rows:                [<rulesModel-shaped objects>],
    //     nextId:              <next free numeric R-id>,
    //     passthrough:         [<PassthroughBlock>...],
    //     duplicateSections:   [<DuplicateGroup>...]
    //   }
    //
    // The rows are already rulesModel-shape (matchValue passed
    // through `_unicodeDecodeHost` for hostlike types, R-NNNN id
    // assigned based on `startId`). Passthrough and duplicate-section
    // diagnostics are surfaced verbatim from the parser for callers
    // that want to wire them into the sidecar or the review
    // dialog.
    function _parseCanonicalRulesAsync(text, targetRoute, startId, callback) {
        var fallback = { rows: [], nextId: Math.max(1, parseInt(startId || 1)),
                         passthrough: [], duplicateSections: [] }
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.rpcPresetParse !== "function") {
            // No bridge available (preview/mock environment). Surface
            // an empty result rather than crashing — the import paths
            // handle empty rows gracefully.
            console.log("preset.parse bridge unavailable — returning empty result")
            callback(fallback)
            return
        }
        var corr = nrrNativeBridge.rpcPresetParse(String(text || ""))
        root.rpc.registerRpcCallback(corr, function(ok, payload, errorCode, errorMessage) {
            if (!ok) {
                console.log("preset.parse failed:", errorCode, errorMessage)
                callback(fallback)
                return
            }
            callback(_buildRulesModelRowsFromParseResult(
                payload, targetRoute, startId))
        })
    }

    // Apply user decisions from
    // PresetImportReviewDialog to the pending parsed import. The
    // closure stored in `_pendingPresetReview.applyAndPersist` is the
    // hook back into `_refreshRulesAfterPresetImport`'s flow — once
    // we've mutated the parsedRowsByRoute / passthroughByRoute maps
    // in place per the user's choices, we just invoke it to apply.
    //
    // `decisions.duplicates[sectionName]` is one of:
    //   "merge"     — keep all occurrences (default, no-op)
    //   "last-wins" — for passthrough: keep only last block with name
    //                 (no-op for known sections — rules are merged)
    //   "ignore"    — drop the section entirely
    //
    // `decisions.reclassify[sectionName]` is one of:
    //   "passthrough" — leave in passthrough (default, no-op)
    //   "zones" / "domains" / "ip" / "cidr" / "ranges" / "windows" — convert each line
    //                 into a rule of that type, drop the passthrough block
    //   "skip"      — drop the passthrough block entirely
    function _applyPresetReviewDecisions(decisions) {
        var ctx = root._pendingPresetReview
        if (!ctx) return
        root._pendingPresetReview = null

        var dups = (decisions && decisions.duplicates) || {}
        var reclass = (decisions && decisions.reclassify) || {}
        var refiled = []

        // Apply duplicate decisions to passthrough first.
        var routes = ["primary", "secondary"]
        for (var ri = 0; ri < routes.length; ri += 1) {
            var route = routes[ri]
            var blocks = ctx.passthroughByRoute[route] || []
            // Group blocks by section name to know which are
            // duplicates within this route.
            var byName = {}
            for (var i = 0; i < blocks.length; i += 1) {
                var b = blocks[i]
                var n = String(b["section-name"] || "")
                if (n === "") continue
                if (!byName.hasOwnProperty(n)) byName[n] = []
                byName[n].push(i)
            }
            // Build a "keep this index?" predicate based on the
            // dup decision for each section name.
            var keep = {}
            for (var k = 0; k < blocks.length; k += 1) keep[k] = true
            for (var name in byName) {
                if (!byName.hasOwnProperty(name)) continue
                if (byName[name].length < 2) continue
                var choice = String(dups[name] || "merge")
                if (choice === "merge") {
                    // No-op — all kept.
                } else if (choice === "last-wins") {
                    // Drop everything except the last occurrence.
                    var arr = byName[name]
                    for (var li = 0; li < arr.length - 1; li += 1) {
                        keep[arr[li]] = false
                    }
                } else if (choice === "ignore") {
                    for (var ii = 0; ii < byName[name].length; ii += 1) {
                        keep[byName[name][ii]] = false
                    }
                }
            }
            // Now apply reclassify decisions. The user picked a
            // target rule type for each unknown section name; we
            // convert the section's raw_text lines into rules and
            // drop the passthrough block.
            var filteredBlocks = []
            for (var fi = 0; fi < blocks.length; fi += 1) {
                if (!keep[fi]) continue
                var blk = blocks[fi]
                var sectionName = String(blk["section-name"] || "")
                var ch = String(reclass[sectionName] || "passthrough")
                if (ch === "passthrough") {
                    filteredBlocks.push(blk)
                } else if (ch === "skip") {
                    // Drop entirely.
                } else {
                    // Reclassify to a known type: its lines become rules of
                    // that type, appended to parsedRowsByRoute below.
                    refiled.push({ route: route, block: blk, target: ch })
                }
            }
            ctx.passthroughByRoute[route] = filteredBlocks
        }

        _reclassifyPassthroughBlocks(ctx, refiled, 0)
    }

    // Re-file the blocks the user re-classified one after another, so the row
    // ids of one route follow on, then apply.
    function _reclassifyPassthroughBlocks(ctx, refiled, at) {
        if (at >= refiled.length) {
            ctx.applyAndPersist()
            return
        }
        var item = refiled[at]
        var startId = (ctx.parsedRowsByRoute[item.route] || []).length + 1
        _reclassifyPassthroughBlock(item.block, item.target, item.route, startId, function(rows) {
            ctx.parsedRowsByRoute[item.route] = (ctx.parsedRowsByRoute[item.route] || []).concat(rows)
            _reclassifyPassthroughBlocks(ctx, refiled, at + 1)
        })
    }

    /// The rows a passthrough block's raw_text stands for under the section
    /// the user picked, read by the same parser as any rules file: disabled
    /// lines, `!`, `?` and `+children` survive, and each row carries the
    /// service's verdict, so a line that is not of the picked type says so
    /// (and offers its own type) instead of being re-filed silently.
    /// `done(rows)` is called exactly once.
    function _reclassifyPassthroughBlock(block, targetSlug, targetRoute, startId, done) {
        // The reclassify dropdown names sections; "windows" stands for the
        // application section, which is this OS's one.
        var header = (targetSlug === "ip") ? "IP"
                   : (targetSlug === "cidr") ? "CIDR"
                   : (targetSlug === "ranges") ? "Ranges"
                   : (targetSlug === "zones") ? "Zones"
                   : (targetSlug === "domains") ? "Domains"
                   : (targetSlug === "windows")
                       ? Rules.appSectionHeader(root.platformProfile ? root.platformProfile.os : "")
                   : ""
        if (header === "") {
            done([])
            return
        }
        var text = "--- " + header + "\n" + String(block["raw-text"] || "")
        _parseCanonicalRulesAsync(text, targetRoute, startId, function(result) {
            done((result && result.rows) || [])
        })
    }

    // Format the "preserved sections" suffix
    // appended to import status banners when the user's preset
    // contained foreign-OS / unsupported sections we passed through. Empty
    // when no passthrough was captured (the suffix simply disappears).
    function _formatImportPassthroughSuffix(passthroughByRoute) {
        // Aggregate sections across routes — `{name: {lines, routes:[]}}`.
        // We sum line counts when the same section appears in both
        // primary and secondary (rare in practice — Linux sections
        // usually only land in one of the two preset files).
        var aggregated = {}
        var order = []
        for (var route in passthroughByRoute) {
            if (!passthroughByRoute.hasOwnProperty(route)) continue
            var blocks = passthroughByRoute[route] || []
            for (var i = 0; i < blocks.length; i += 1) {
                var block = blocks[i] || {}
                var name = String(block["section-name"] || "")
                if (name === "") continue
                if (!aggregated.hasOwnProperty(name)) {
                    aggregated[name] = 0
                    order.push(name)
                }
                aggregated[name] += parseInt(block["content-lines"] || 0)
            }
        }
        if (order.length === 0) return ""
        order.sort()
        var parts = []
        for (var j = 0; j < order.length; j += 1) {
            var n = order[j]
            parts.push(root.tr("status.preset-import-section-entry",
                "{name} ({count} lines)")
                .replace("{name}", n)
                .replace("{count}", String(aggregated[n])))
        }
        return " " + root.tr("status.preset-import-passthrough-suffix",
            "Preserved foreign-OS sections: {sections}.")
            .replace("{sections}", parts.join(", "))
    }

    // Convert a list of parser PassthroughBlocks (as wire JSON) into
    // the `{sectionName: rawText}` map the sidecar's
    // `passthrough.write` opcode expects, then dispatch the write.
    // Called once per route after a successful import. Last-wins on
    // duplicate section_name within the same file — duplicates will
    // be surfaced to the user via the review dialog.
    // `keepOwn`: a merge, whose set goes beside the user's sections; the user's
    // copy of a section is read first, so it comes first.
    function _writeImportedPassthrough(route, blocks, keepOwn) {
        if (typeof nrrNativeBridge === "undefined" || !nrrNativeBridge
                || typeof nrrNativeBridge.rpcSidecarPassthroughWrite !== "function") {
            return
        }
        if (keepOwn) {
            if (typeof nrrNativeBridge.rpcSidecarPassthroughRead !== "function") return
            var readCorr = nrrNativeBridge.rpcSidecarPassthroughRead(route)
            root.rpc.registerRpcCallback(readCorr, function(ok, payload) {
                // An unreadable store is not an empty one: writing would erase it.
                if (!ok) return
                var held = (payload && payload.sections) || {}
                var own = []
                for (var name in held) {
                    if (held.hasOwnProperty(name))
                        own.push({ "section-name": name, "raw-text": String(held[name] || "") })
                }
                _writeImportedPassthrough(route, own.concat(blocks || []), false)
            })
            return
        }
        // A section written twice is kept whole ("merge"): the second copy
        // must not erase the first.
        var sections = Pure.mergePassthroughBlocks(blocks)
        // Atomic replace via the sidecar handler: even an empty map clears
        // what a replaced set left for this route.
        var corr = nrrNativeBridge.rpcSidecarPassthroughWrite(route, sections)
        root.rpc.registerRpcCallback(corr, function(ok, payload) {
            if (ok) root.passthroughRevision += 1
            // The import notice already named every section as preserved;
            // the store refuses one too large to keep, and the user must hear it.
            var dropped = (ok && payload && payload.dropped) || []
            if (dropped.length === 0) return
            root.setStatus(root.tr("status.preset-import-passthrough-dropped",
                "Not preserved, too large to store: {sections}.")
                .replace("{sections}", dropped.join(", ")))
        })
    }

    // Map a `preset.parse` response payload to the rulesModel row
    // shape callers expect. Splits the Punycode→Unicode boundary
    // conversion from the parser proper (the Rust parser deliberately
    // doesn't know about it — see preset_parser.rs).
    function _buildRulesModelRowsFromParseResult(payload, targetRoute, startId) {
        var result = (payload && payload.result) || {}
        var rules = result.rules || []
        var rows = []
        var nextId = Math.max(1, parseInt(startId || 1))
        // The service's verdict on individual rows, by `id-hint`. Only rows it
        // would refuse or warn about travel, so a clean file yields an empty
        // map and every row keeps the default "valid".
        var verdicts = {}
        var flagged = (payload && payload.validation) || []
        for (var v = 0; v < flagged.length; v += 1) {
            verdicts[String(flagged[v]["id-hint"])] = flagged[v]
        }
        for (var i = 0; i < rules.length; i += 1) {
            var r = rules[i]
            var ruleType = String(r["rule-type"] || "")
            var matchValue = String(r["match-value"] || "")
            // Boundary conversion (inbound): legacy rule files may
            // carry ACE/Punycode on host-like types; decode to Unicode
            // so the table displays the human form. ASCII passes
            // through unchanged.
            var displayValue = Rules.isHostlikeRuleType(ruleType)
                ? root._unicodeDecodeHost(matchValue)
                : Rules.parsedRuleStoredValue(r)
            // Absent for a row the service did not flag, which is the common
            // case: the roles below then fall back to "valid".
            var verdict = verdicts[String(r["id-hint"])]
            rows.push({
                id: "R-" + ("0000" + String(nextId)).slice(-4),
                enabled: !!r.enabled,
                ruleType: ruleType,
                ruleTypeTitle: root.ruleTypeLabel(ruleType),
                matchValue: displayValue,
                // A parsed `!` rule shows as "block" whichever file it
                // came from; a `?` rule keeps its file's route and its mark.
                targetRoute: Rules.parsedRuleTargetRoute(r, targetRoute),
                verify: Rules.parsedRuleVerify(r),
                comment: String(r.comment || ""),
                // Provenance the parser lifted out of the `--- Auto` section's
                // inline comment. Kept as three scalar roles (matching the
                // service snapshot rows) so an imported app-authored rule
                // still says who wrote it and why — and so re-submitting the
                // model does not turn it back into a user-authored rule.
                originReason: (r.origin && r.origin.reason !== undefined)
                    ? String(r.origin.reason) : "",
                originAnchor: (r.origin && r.origin.anchor !== undefined)
                    ? String(r.origin.anchor) : "",
                originAdded: (r.origin && r.origin.added !== undefined)
                    ? String(r.origin.added) : "",
                // Same three roles the service's own rows carry, so the table's
                // red state works on an imported file too. Without them an
                // IPv6 address typed into a rules file read as accepted right
                // up to the apply that refused the whole file.
                validationStatus: String((verdict && verdict.status) || "valid"),
                validationMessageKey: String((verdict && verdict["message-key"]) || ""),
                // Empty object, never null — see the note at the service-row
                // builder in Main.qml: `null` makes ListModel warn per row.
                validationMessageArgs: (verdict && verdict.args) ? verdict.args : ({})
            })
            nextId += 1
        }
        return {
            rows: rows,
            nextId: nextId,
            passthrough: result.passthrough || [],
            duplicateSections: result["duplicate-sections"] || [],
            // The service's verdict on the same bytes, absent when the file is
            // within every limit. Carried out of the parse rather than checked
            // later: the dialog must not open on a file that cannot be applied.
            rejected: (payload && payload.rejected) || null,
            // Same channel, opposite verdict: the file imports, but its header
            // declares a format this build does not fully read. `{found,
            // supported}` when so, absent otherwise.
            newerFormat: (payload && payload["format-version"]) || null
        }
    }

    // Set while a file declaring a newer format version is being imported, so
    // the outcome banner can carry the note. A parse-time status line would be
    // overwritten by the import result; the user has to be told at the end,
    // beside what was actually imported.
    property var _newerFormatNotice: null

    // The " Written by a newer version…" tail of the import banner. Empty when
    // the file is within this build's format, so the suffix disappears — the
    // same shape as the preserved-sections suffix beside it.
    function _formatNewerFormatSuffix() {
        var n = _newerFormatNotice
        if (!n) return ""
        return " " + root.tr("status.preset-import-newer-format",
            "The file declares format version {found}; this build reads version {supported}. Rules in sections it does not know were kept but not applied.")
            .replace("{found}", String(n.found || ""))
            .replace("{supported}", String(n.supported || ""))
    }

    // What to tell the user about a file the service will refuse, in their own
    // language. The launcher sends a slug plus numbers precisely so the
    // sentence is built here.
    function _presetRejectionText(rejected) {
        var code = String((rejected && rejected.code) || "")
        var limit = String((rejected && rejected.limit) || "")
        if (code === "too-many-rules") {
            return root.tr("status.preset-import-too-many-rules",
                "The file holds {count} rules, more than the {limit} a rule set may have. Split it into two files or remove some rules.")
                .replace("{count}", String(rejected.count || ""))
                .replace("{limit}", limit)
        }
        if (code === "file-too-large") {
            return root.tr("status.preset-import-too-large",
                "The file is {size} bytes, over the {limit}-byte limit for a rule set.")
                .replace("{size}", String(rejected.size || ""))
                .replace("{limit}", limit)
        }
        if (code === "value-too-long") {
            return root.tr("status.preset-import-value-too-long",
                "A value in section {section} is {length} characters long, over the limit of {limit}.")
                .replace("{section}", String(rejected.section || ""))
                .replace("{length}", String(rejected.length || ""))
                .replace("{limit}", limit)
        }
        if (code === "comment-too-long") {
            return root.tr("status.preset-import-comment-too-long",
                "A comment in section {section} is {length} characters long, over the limit of {limit}.")
                .replace("{section}", String(rejected.section || ""))
                .replace("{length}", String(rejected.length || ""))
                .replace("{limit}", limit)
        }
        return root.tr("status.preset-import-refused",
            "This file cannot be imported as a rule set.")
    }

    // Refresh `rulesModel` after a successful preset
    // import (online activation OR offline fallback). Honours
    // `state.mode`:
    //   - "replace" (default): clear-target-then-append. Both-routes
    //                          clears everything; single-route clears
    //                          only that route's rows.
    //   - "merge":             keep all existing rows; append rows
    //                          from the import that don't match any
    //                          existing (ruleType, matchValue,
    //                          targetRoute) triple. Comments / disabled
    //                          state on the existing row win — the
    //                          user's manual edits are preserved.
    function _refreshRulesAfterPresetImport(state, options) {
        if (!state) return
        var opts = options || {}
        if (typeof opts.commentContext === "undefined" && commentEditor) {
            var before = Rules.mergeKeysOf(root.rulesModel)
            commentEditor.beginCommentEdit(false, function(snapshot) {
                var captured = Object.assign({}, opts, {
                    commentContext: { checkpoint: snapshot && snapshot.checkpoint, keysBefore: before }
                })
                _refreshRulesAfterPresetImport(state, captured)
            })
            return
        }
        // Online-success callers pass `skipApply: true` because the
        // service-side activation will fan back to us via the snapshot
        // push; touching rulesModel locally would race with the push.
        // Offline callers (when the service is unreachable) need
        // `skipApply: false` so the rules show up immediately.
        var skipApply = !!opts.skipApply
        var onComplete = typeof opts.onComplete === "function" ? opts.onComplete : null
        var mode = String(state.mode || "replace")
        var target = String(state.targetRoute || "")
        if (target !== "both" && target !== "primary" && target !== "secondary") {
            return
        }
        // Async parse via launcher RPC.
        // For the "both" target we need to await two parse results
        // before applying the merge/replace, so a small counter
        // serialises them. The parser is fast (sub-ms even for large
        // presets) so the user-visible delay
        // between this call and `_applyImportMerge`/`_applyImportReplace`
        // is dominated by the RPC round-trip (≈1–3 ms on the named
        // pipe — well under any UI animation budget).
        var parsedRowsByRoute = {}
        var passthroughByRoute = {}
        var duplicatesByRoute = {}
        // Taken now: the activated revision may replace the table before the
        // parse answers, and a merge writes comments only for rules it adds.
        var context = opts.commentContext
        var keysBefore = context ? context.keysBefore : Rules.mergeKeysOf(root.rulesModel)
        var pending = (target === "both") ? 2 : 1
        // Inner "do the work" closure — invoked either immediately
        // from finalise() (no review needed) or after the user
        // confirms PresetImportReviewDialog.
        var applyAndPersist = function() {
            var added = 0
            if (!skipApply) {
                if (mode === "merge") {
                    added = _applyImportMerge(parsedRowsByRoute)
                } else {
                    _applyImportReplace(target, parsedRowsByRoute)
                }
            }
            // Sections for other systems, fire and forget: a replace takes the
            // set's, a merge keeps the user's beside them.
            var passthroughRoutes = (target === "both")
                ? ["primary", "secondary"]
                : [target]
            for (var pi = 0; pi < passthroughRoutes.length; pi += 1) {
                var pr = passthroughRoutes[pi]
                _writeImportedPassthrough(pr, passthroughByRoute[pr] || [], mode === "merge")
            }
            // Surface the summary back to the
            // caller so it can compose the status-banner text with
            // counts the user can actually verify ("Imported 67 rules,
            // preserved Linux (12 lines), MacOS (8 lines)"). The
            // callback receives an aggregate across all touched
            // routes; the caller decides how to format/localise it.
            var importedComments = Rules.importedCommentRows(parsedRowsByRoute, mode, keysBefore)
            _writeImportedComments(importedComments, context && context.checkpoint, function() {
                if (!onComplete) return
                var rulesCount = 0
                for (var rk in parsedRowsByRoute) {
                    if (parsedRowsByRoute.hasOwnProperty(rk)) {
                        rulesCount += (parsedRowsByRoute[rk] || []).length
                    }
                }
                onComplete({
                    rulesCount: rulesCount,
                    addedCount: added,
                    passthroughByRoute: passthroughByRoute,
                    duplicatesByRoute: duplicatesByRoute,
                    target: target,
                    mode: mode
                })
            })
        }

        // Gate before applyAndPersist on
        // user input when the parser flagged ambiguity. Opens the
        // review dialog with aggregated diagnostics across all
        // touched routes; the user's decisions drive duplicate-merge
        // policy and reclassify of unknown sections.
        var finalise = function() {
            pending -= 1
            if (pending > 0) return
            var aggregatedDuplicates = []
            var aggregatedUnknowns = []
            var seenDup = {}
            var seenUnk = {}
            for (var rk in duplicatesByRoute) {
                if (!duplicatesByRoute.hasOwnProperty(rk)) continue
                var dups = duplicatesByRoute[rk] || []
                for (var di = 0; di < dups.length; di += 1) {
                    var d = dups[di] || {}
                    var dn = String(d["section-name"] || "")
                    if (dn === "" || seenDup[dn]) continue
                    seenDup[dn] = true
                    aggregatedDuplicates.push(d)
                }
            }
            for (var rk2 in passthroughByRoute) {
                if (!passthroughByRoute.hasOwnProperty(rk2)) continue
                var blocks = passthroughByRoute[rk2] || []
                for (var bi = 0; bi < blocks.length; bi += 1) {
                    var b = blocks[bi] || {}
                    var bn = String(b["section-name"] || "")
                    // An OS section is passthrough only because it belongs to
                    // another OS — never a question for the user. Surface every
                    // other unknown for reclassification (Cidr, Ports, custom).
                    if (bn === "" || bn === "Windows" || bn === "Linux" || bn === "MacOS") continue
                    if (seenUnk[bn]) continue
                    seenUnk[bn] = true
                    aggregatedUnknowns.push(b)
                }
            }
            var needsReview = aggregatedDuplicates.length > 0
                || aggregatedUnknowns.length > 0
            if (!needsReview) {
                applyAndPersist()
                return
            }
            // Stash the in-flight state on root so the dialog's
            // approved/cancelled handlers can reach it.
            root._pendingPresetReview = {
                parsedRowsByRoute: parsedRowsByRoute,
                passthroughByRoute: passthroughByRoute,
                duplicatesByRoute: duplicatesByRoute,
                target: target,
                mode: mode,
                applyAndPersist: applyAndPersist
            }
            root.presetImportReviewDialog.duplicates = aggregatedDuplicates
            root.presetImportReviewDialog.unknowns = aggregatedUnknowns
            root.presetImportReviewDialog.open()
        }

        var refused = false
        _newerFormatNotice = null
        var parseRoute = function(route, b64) {
            _parseCanonicalRulesAsync(
                root._b64ToUtf8(b64 || ""),
                route,
                1,
                function(result) {
                    // A file the service would refuse stops here, before the
                    // dialog: choosing sections and resolving duplicates in a
                    // file that is going to be rejected whole is work thrown
                    // away.
                    if (result.rejected) {
                        if (!refused) {
                            refused = true
                            root.statusLine = _presetRejectionText(result.rejected)
                        }
                        return
                    }
                    if (refused) return
                    // First route wins: both files of a "both routes" import
                    // come from one preset, and two identical notes are noise.
                    if (result.newerFormat && !_newerFormatNotice) {
                        _newerFormatNotice = result.newerFormat
                    }
                    parsedRowsByRoute[route] = result.rows
                    passthroughByRoute[route] = result.passthrough
                    duplicatesByRoute[route] = result.duplicateSections
                    finalise()
                }
            )
        }
        if (target === "both") {
            parseRoute("primary", state.primaryBytesB64)
            parseRoute("secondary", state.secondaryBytesB64)
        } else {
            parseRoute(target, state.bytesB64)
        }
    }

    // SQLite compares and writes the file's comments while holding the same
    // transaction. On a conflict, display the value that won in the store.
    function _writeImportedComments(rows, checkpoint, settled) {
        if (rows.length === 0 || !commentEditor) {
            settled()
            return
        }
        var keys = {}
        for (var i = 0; i < rows.length; i += 1)
            keys[Rules.sidecarRuleSignatureString(rows[i])] = true
        commentEditor.commitCommentEdit(checkpoint, rows, function(result) {
            if (result) root._overlaySidecarCommentsOntoRulesModel(undefined, keys)
            // A merge enters a second apply flow that can export associated
            // files. Let its comment write settle before that flow can begin.
            settled()
            var message = commentEditor.commentEditMessage(result)
            if (message !== "") root.showNotice(root.tr("status.sidecar-comments-title", "Rule comments"), message)
        })
    }

    function _applyImportReplace(target, parsedRowsByRoute) {
        root._rulesNavigationReadGeneration += 1
        console.time("[perf] _applyImportReplace")
        if (target === "both") {
            Pure.clearModel(root.rulesModel)
        } else {
            // Block rules came from the secondary file, so they go with it.
            for (var k = root.rulesModel.count - 1; k >= 0; k -= 1) {
                if (Rules.routeBucket(root.rulesModel.get(k).targetRoute) === target) {
                    root.rulesModel.remove(k)
                }
            }
        }
        var maxN = root._maxRuleNumericId()
        var nextId = maxN + 1
        var routes = (target === "both") ? ["primary", "secondary"] : [target]
        for (var i = 0; i < routes.length; i += 1) {
            var rows = parsedRowsByRoute[routes[i]] || []
            var batch = []
            for (var j = 0; j < rows.length; j += 1) {
                var row = rows[j]
                row.id = "R-" + ("0000" + String(nextId)).slice(-4)
                row.aceMatchValue = root._aceLowerForSearch(row.matchValue)
                batch.push(row)
                nextId += 1
            }
            // One append for the whole route — see `_appendRowsChunked`.
            if (batch.length > 0) root.rulesModel.append(batch)
        }
        console.timeEnd("[perf] _applyImportReplace")
    }

    // The one merge both clients make (`Rules.importMergePlan`): every own row
    // stays, the set's new rows are appended. Returns how many were added.
    function _applyImportMerge(parsedRowsByRoute) {
        var own = []
        for (var k = 0; k < root.rulesModel.count; k += 1) own.push(root.rulesModel.get(k))
        var imported = (parsedRowsByRoute.primary || []).concat(parsedRowsByRoute.secondary || [])
        var plan = Rules.importMergePlan(own, imported)
        if (plan.plain.length > 0 || plan.add.length > 0)
            root._rulesNavigationReadGeneration += 1
        for (var p = 0; p < plan.plain.length; p += 1)
            root.rulesModel.setProperty(plan.plain[p], "verify", false)
        for (var q = 0; q < plan.plainAdded.length; q += 1)
            imported[plan.plainAdded[q]].verify = false
        var nextId = root._maxRuleNumericId() + 1
        var batch = []
        for (var i = 0; i < plan.add.length; i += 1) {
            var row = imported[plan.add[i]]
            row.id = "R-" + ("0000" + String(nextId)).slice(-4)
            row.aceMatchValue = root._aceLowerForSearch(row.matchValue)
            batch.push(row)
            nextId += 1
        }
        // One append for the whole set — see `_appendRowsChunked`.
        if (batch.length > 0) root.rulesModel.append(batch)
        return batch.length
    }


    // Offline / disconnected import fallback.
    //
    // When the service is stopped or not installed, the
    // `rpcMutationSubmit("preset-import", …, dry-run)` call fails with
    // `transport-disconnected`. Without this fallback the user's
    // pick-and-import gesture silently dies into `statusLine`. Per UX
    // requirement: "rules MUST appear in GUI in any case; the service
    // can start later".
    //
    // We populate `rulesModel` from the imported bytes directly,
    // record the source paths in prefs (so the close-flow's
    // SaveBeforeCloseDialog still knows where to write), and mark the
    // section dirty so a future `Save & review…` can push the new
    // revision once the service is reachable.
    function _applyPresetImportOffline(state, reasonLabel, kind) {
        if (!state) return
        // A load the user asked for that could not reach the service is a
        // message box, not a status line: the window that started it may be
        // gone (the first-run window closes on Finish).
        var name = _ruleSetName(state)
        if (!state.hydration && name !== "") {
            var reason = String(reasonLabel || "")
            if (reason === "transport-disconnected" && typeof root.ipcErrorLabel === "function")
                reason = root.ipcErrorLabel(reason)
            var body = kind === "not-installed"
                ? root.tr("dialog.rule-set-not-applied.not-installed",
                    "«{name}»: the background service is not installed, so these rules are not in use. They are kept and will be offered for applying once the service is installed and running.")
                : root.tr("dialog.rule-set-not-applied.service-down",
                    "«{name}»: the service could not be started, so these rules are not in use yet ({reason}). They are kept and will be offered for applying as soon as the service runs.")
            root.showNotice(root.tr("dialog.rule-set-not-applied.title", "Rule set not applied"),
                body.replace("{name}", name).replace("{reason}", reason))
        }
        _refreshRulesAfterPresetImport(state, {
            // Offline path applies rules locally — there's no service
            // to fan them back via snapshot push, so we own the GUI's
            // copy of the rules.
            skipApply: false,
            onComplete: function(summary) {
                if (root.boundFilesController) root.boundFilesController.tableFromFiles = true
                // Compose status with the
                // imported-rules count and any preserved-passthrough
                // suffix. Setting statusLine inside the callback
                // (rather than after the call) guarantees the banner
                // reflects the actual import outcome, not a
                // "started-then-finished" gap that the async parser
                // flow would otherwise expose.
                var base = state.hydration
                    ? root.tr("status.rules-shown-from-files",
                        "The service is not running, so these {count} rule(s) are what your files hold. They will be compared with what the service applies once it starts.")
                        .replace("{count}", String(summary.rulesCount))
                    : root.tr("status.preset-import-offline",
                        "Loaded {count} rules. The service is not reachable — start it and press Apply.")
                        .replace("{count}", String(summary.rulesCount))
                root.statusLine = base
                    + _formatImportPassthroughSuffix(summary.passthroughByRoute)
                    + _formatNewerFormatSuffix()
                // Mark the offline import on disk so it survives BOTH a
                // mid-session service start (the post-connect backlog dialog
                // offers to apply it) AND a full GUI restart under admin (the
                // cold-start collect finds the marker). Mirrors what offline
                // rule EDITS do via `startOfflineApplyFlow`. `sha256Hex` is
                // sync, and the model is fully populated here (the offline
                // apply path is synchronous, unlike the chunked service
                // refetch).
                if (!state.hydration
                        && typeof nrrNativeBridge !== "undefined" && nrrNativeBridge
                        && typeof nrrNativeBridge.sha256Hex === "function"
                        && typeof nrrNativeBridge.rpcSidecarPendingApplyWrite === "function") {
                    var parkJson = root._buildRulesJsonFromModel()
                    // Skip parking on a serializer failure (falsy return) —
                    // the imported rows stay in the model, only the on-disk
                    // park is skipped.
                    if (parkJson) {
                        var parkHash = nrrNativeBridge.sha256Hex(parkJson)
                        root._parkPendingApply(parkHash, root.rulesModel.count)
                        root._offlineRulesPendingPush = true
                    }
                }
            }
        })
        _bindImportedSourcePaths(state)
        // Don't mark dirty in offline mode. The rules
        // were imported FROM files and `lastSavedPath*` now points to
        // them — there's no server state to diverge from. Marking
        // dirty caused the UnsavedChangesGuard to nag the user with
        // Cancel/Discard prompts on every section navigation, which
        // is the opposite of what they want after a fresh import.
        // When the service comes online, the user can push manually
        // via the Rules toolbar's "Save and review..." button.
        root.setUnsavedChanges("rules", false)
    }


    /// Kicks off the dry-run pass for PresetImport.
    /// `targetRoute` ∈ {"primary","secondary"}. `bytesB64` is the
    /// already-base64-wrapped preset file body (read by
    /// `nrrNativeBridge.readFileBytes`). `sourcePath` is stashed so
    /// the review flow can save it into `UiPreferences::last_saved_path_<role>`.
    /// A refused import has an empty diff; saying "Nothing to apply" and
    /// binding its files as matching would call it in force. True when refused.
    function _announcePreviewRefusal(summary, options) {
        var refusal = Pure.previewRefusal(summary)
        if (!refusal) return false
        _reportImportFailure(root.tr("status.preset-import-failed", "Could not load the rules: ")
            + root.previewRefusalText(refusal), options)
        return true
    }

    /// A failed import in the status bar and in a message box: the caller's
    /// own window may have closed. Hydration was not asked for and stays quiet.
    function _reportImportFailure(text, options) {
        root.statusLine = text
        if (!(options && options.hydration === true)) {
            root.showNotice(root.tr("dialog.rules-not-imported.title", "The rules were not imported"), text)
        }
    }

    /// A load the alert gate refused, run again once no alert holds changes:
    /// the user who picked a set does not pick it twice. A newer one replaces it.
    property var _afterAlertAck: null

    /// True when `code` is the alert gate and the load waits for it.
    function _holdForAlert(code, options, again) {
        if (String(code || "") !== root.rpc.securityAlertGateCode
                || (options && options.hydration === true)) return false
        _afterAlertAck = again
        var name = _ruleSetName(root.pendingPresetImportState)
        // What happened, then what to press.
        var text = (name !== ""
            ? root.tr("status.rule-set-waits-for-alert",
                "The rule set «{name}» is not loaded yet: a security alert needs your confirmation first, then it loads by itself.")
                .replace("{name}", name)
            : root.tr("status.rules-wait-for-alert",
                "The rules are not loaded yet: a security alert needs your confirmation first, then they load by themselves."))
            + "\n\n" + root.tr("status.alert-how-to-acknowledge",
                "Press \"Open the alert\", then \"Acknowledge\".")
        root.statusLine = text
        root.showNotice(root.tr("dialog.rules-wait-for-alert.title", "The rules are not loaded yet"), text)
        return true
    }

    function _resumeAfterAlertAck() {
        if (typeof _afterAlertAck !== "function" || !root.securityAlertsKnown
                || root.securityAlertsUnreadable) return
        var items = root.securityAlertItems || []
        for (var i = 0; i < items.length; i++) {
            if (items[i] && items[i].state === "active") return
        }
        var again = _afterAlertAck
        _afterAlertAck = null
        again()
        if (typeof root.returnFromSecurityAlerts === "function") root.returnFromSecurityAlerts()
    }

    property Connections _alertWatch: Connections {
        target: presetImportController.root
        ignoreUnknownSignals: true
        function onSecurityAlertItemsChanged() {
            Qt.callLater(presetImportController._resumeAfterAlertAck)
        }
    }

    /// How the set is named to the user: the name it was picked by, else the
    /// folder of a set's two files, else the file. Empty for a load of no
    /// file (the rollback to an empty book), which announces nothing.
    function _ruleSetName(st) {
        var label = String((st && st.label) || "")
        if (label !== "") return label
        var path = String((st && (st.primaryPath || st.secondaryPath || st.sourcePath)) || "")
            .replace(/\\/g, "/")
        if (path === "") return ""
        var parts = path.split("/")
        var file = parts[parts.length - 1]
        if (/^rules_(primary|secondary)\.txt$/i.test(file) && parts.length > 1)
            return Pure.displayText(parts[parts.length - 2])
        return Pure.displayText(file)
    }

    // A load the user asked for reaches the service in the same action: a
    // stopped service is started first. Hydration only puts the bound files on
    // screen and never starts a service the user may have stopped on purpose.
    // A start that does not happen keeps the rules on screen and parked for
    // the service, and says why.
    function _whenServiceUp(options, run) {
        if ((options && options.hydration) || !root.serviceStarter) {
            run()
            return
        }
        // The load's own state: a newer load may have replaced the pending one
        // by the time this start fails.
        var state = root.pendingPresetImportState
        root.serviceStarter.startIfStoppedThen(run, function(reason, kind) {
            _applyPresetImportOffline(state, String(reason || ""), kind)
        })
    }

    // A dry run that found no channel right after the start waits, once and
    // bounded, for the service to answer before the load goes offline.
    function _retryWhenAnswering(options, state, again) {
        if ((options && options.hydration) || !root.serviceStarter
                || typeof root.serviceStarter.waitForAnswerThen !== "function") return false
        root.serviceStarter.waitForAnswerThen(again, function(reason) {
            _applyPresetImportOffline(state, String(reason || "transport-disconnected"))
        })
        return true
    }

    /// A merge is the table's, as in the terminal UI: the set is added to the
    /// rules on screen and the table goes through the ordinary review. The set
    /// import replaces the routes it covers, so a merge never goes there, and
    /// the user's own files stay the ones the rules are saved to.
    function _startMergeLoad(state, options) {
        _whenServiceUp(options, function() {
            _refreshRulesAfterPresetImport(state, {
                skipApply: false,
                onComplete: function(summary) {
                    root.setUnsavedChanges("rules", true)
                    root.reviewFlowController._guardApplyRules(function(ok) {
                        if (ok) _announceMergeApplied(state, summary.addedCount || 0)
                    }, "rule-set-merge")
                }
            })
        })
    }

    function _announceMergeApplied(st, added) {
        var name = _ruleSetName(st)
        if (name === "") return
        root.showNotice(root.tr("dialog.rule-set-applied.title", "Rule set applied"),
            Plurals.counted(root.tr, "dialog.rule-set-merged.body.", added,
                "«{name}»: {count} new rule added to yours.",
                "«{name}»: {count} new rules added to yours.")
                .replace("{name}", name))
    }

    function startPresetImportReviewFlow(targetRoute, bytesB64, sourcePath, mode, options) {
        if (!root.bridgeAvailable) {
            console.log("preset-import: bridge unavailable, aborting")
            _reportImportFailure(root.tr("status.bridge-unavailable", "Service bridge not connected."), options)
            return
        }
        var corr = "preset-import-" + Date.now() + "-" + Math.floor(Math.random() * 1e6)
        var payload = {
            "include-child-processes": false,
            "import-only-active": root.importOnlyActiveSession,
            "correlation-id": corr
        }
        if (String(targetRoute) === "primary") {
            payload["primary-bytes-b64"] = String(bytesB64 || "")
        } else {
            payload["secondary-bytes-b64"] = String(bytesB64 || "")
        }
        root.pendingPresetImportState = {
            targetRoute: String(targetRoute || ""),
            bytesB64: String(bytesB64 || ""),
            sourcePath: String(sourcePath || ""),
            // "replace" (default) clears the target
            // route(s) before applying; "merge" keeps existing rows
            // and skips (ruleType, matchValue, targetRoute) dups.
            mode: (String(mode || "replace") === "merge") ? "merge" : "replace",
            correlationId: corr,
            summary: null,
            confirmationToken: "",
            hydration: !!(options && options.hydration),
            label: String((options && options.label) || "")
        }
        if (root.pendingPresetImportState.mode === "merge" && !root.pendingPresetImportState.hydration) {
            _startMergeLoad(root.pendingPresetImportState, options)
            return
        }
        root._activeReviewKind = "preset-import"
        var loadState = root.pendingPresetImportState
        var retried = false
        _whenServiceUp(options, function dryRun() {
        var rpcCorr = nrrNativeBridge.rpcMutationSubmit(
            "preset-import", payload, true /* dryRun */, ""
        )
        root.rpc.registerLongRpcCallback(rpcCorr, function(ok, p, code, msg) {
            if (!ok) {
                console.log("preset-import: dry-run failed:", code, msg)
                if (_holdForAlert(code, options, function() {
                    presetImportController.startPresetImportReviewFlow(targetRoute, bytesB64, sourcePath, mode, options)
                })) return
                if (String(code) === "transport-disconnected") {
                    if (!retried) {
                        retried = true
                        if (_retryWhenAnswering(options, loadState, dryRun)) return
                    }
                    _applyPresetImportOffline(loadState, String(code))
                    return
                }
                var label = (typeof root.ipcErrorLabel === "function")
                    ? root.ipcErrorLabel(String(code || "unknown"))
                    : String(code || "unknown")
                _reportImportFailure(root.tr("status.preset-import-dry-run-failed",
                    "Could not check the rules being loaded: ") + label, options)
                return
            }
            var summary = (p && p["review-summary"]) || p || {}
            var token = (p && p["confirmation-token"]) || ""
            if (_announcePreviewRefusal(summary, options)) return
            // Re-importing a preset that already
            // matches the active rules yields an empty diff (content-based
            // diff, domain fix same day). Surface a plain notice instead of an
            // empty review dialog.
            if (Pure.reviewSummaryIsEmpty(summary)) {
                // "Nothing to apply" still means the file was READ and its
                // rules match what is active — the app IS in sync with that
                // file, so bind it as the route's source. Skipping this made
                // re-loading an already-active set look like it did nothing.
                _bindImportedSourcePaths(root.pendingPresetImportState)
                root.showNotice(
                    root.tr("dialog.nothing-to-apply.title", "Nothing to apply"),
                    root.tr("dialog.nothing-to-apply.body",
                        "Nothing to apply: the rules on screen are already in use."))
                return
            }
            _reviewOrApply(summary, token, options)
        })
        })
    }

    /// Both-routes variant for the first-run wizard
    /// and country-preset / builtin-demo paths. Differs from
    /// `startPresetImportReviewFlow` only in payload assembly: both
    /// byte fields are populated so the server-side
    /// `PresetImportTarget::BothRoutes` branch fires, producing one
    /// revision covering both routes.
    /// `options.hydration` marks a load the APP started to have something on
    /// screen (cold start with the service down), not one the user asked for.
    /// The difference matters offline: a user's import is work to be pushed
    /// once the service is up, while hydration is only a view of the bound
    /// files and must never be offered back as "changes you made".
    /// `options.mode` is the same replace/merge choice the single-route entry
    /// takes as its own parameter; both-routes had none at all, so the loader's
    /// "Merge" silently cleared the very rules it promised to keep.
    function startBothRoutesPresetImportReviewFlow(primaryBytesB64, secondaryBytesB64, primaryPath, secondaryPath, options) {
        if (!root.bridgeAvailable) {
            console.log("preset-import-both: bridge unavailable, aborting")
            _reportImportFailure(root.tr("status.bridge-unavailable", "Service bridge not connected."), options)
            return
        }
        var corr = "preset-import-both-" + Date.now() + "-" + Math.floor(Math.random() * 1e6)
        var payload = {
            "include-child-processes": false,
            "import-only-active": root.importOnlyActiveSession,
            "correlation-id": corr
        }
        if (primaryBytesB64) {
            payload["primary-bytes-b64"] = String(primaryBytesB64)
        }
        if (secondaryBytesB64) {
            payload["secondary-bytes-b64"] = String(secondaryBytesB64)
        }
        // Store both paths through `targetRoute` = "both"; the
        // execute path special-cases it. `bytesB64` carries the
        // primary for re-trigger fallback (retry flow uses single-
        // route only since it doesn't yet have a two-path
        // re-issue helper).
        root.pendingPresetImportState = {
            targetRoute: "both",
            bytesB64: String(primaryBytesB64 || secondaryBytesB64 || ""),
            sourcePath: String(primaryPath || secondaryPath || ""),
            primaryBytesB64: String(primaryBytesB64 || ""),
            secondaryBytesB64: String(secondaryBytesB64 || ""),
            primaryPath: String(primaryPath || ""),
            secondaryPath: String(secondaryPath || ""),
            mode: (options && String(options.mode) === "merge") ? "merge" : "replace",
            correlationId: corr,
            summary: null,
            confirmationToken: "",
            hydration: !!(options && options.hydration),
            label: String((options && options.label) || "")
        }
        if (root.pendingPresetImportState.mode === "merge" && !root.pendingPresetImportState.hydration) {
            _startMergeLoad(root.pendingPresetImportState, options)
            return
        }
        root._activeReviewKind = "preset-import"
        var startedAtMs = Date.now()
        var loadState = root.pendingPresetImportState
        var retried = false
        _whenServiceUp(options, function dryRun() {
        var rpcCorr = nrrNativeBridge.rpcMutationSubmit(
            "preset-import", payload, true /* dryRun */, ""
        )
        root.rpc.registerLongRpcCallback(rpcCorr, function(ok, p, code, msg) {
            if (!ok) {
                console.log("preset-import-both: dry-run failed:", code, msg)
                if (_holdForAlert(code, options, function() {
                    presetImportController.startBothRoutesPresetImportReviewFlow(primaryBytesB64,
                        secondaryBytesB64, primaryPath, secondaryPath, options)
                })) return
                if (String(code) === "transport-disconnected") {
                    if (!retried) {
                        retried = true
                        if (_retryWhenAnswering(options, loadState, dryRun)) return
                    }
                    _applyPresetImportOffline(loadState, String(code))
                    return
                }
                _reportImportFailure(root.tr("status.preset-import-dry-run-failed",
                    "Could not check the rules being loaded: ") +
                    ((typeof root.ipcErrorLabel === "function")
                        ? root.ipcErrorLabel(String(code || "unknown"))
                        : String(code || "unknown")), options)
                return
            }
            if (root.reviewIsSuperseded(startedAtMs)) {
                root.announceReviewSuperseded()
                return
            }
            var summary = (p && p["review-summary"]) || p || {}
            var token = (p && p["confirmation-token"]) || ""
            if (_announcePreviewRefusal(summary, options)) return
            // No-op re-import → plain notice
            // instead of an empty review dialog (see single-route variant).
            if (Pure.reviewSummaryIsEmpty(summary)) {
                // Bind the source paths anyway — the files were read and match
                // the active rules (see the single-route variant).
                _bindImportedSourcePaths(root.pendingPresetImportState)
                root.showNotice(
                    root.tr("dialog.nothing-to-apply.title", "Nothing to apply"),
                    root.tr("dialog.nothing-to-apply.body",
                        "Nothing to apply: the rules on screen are already in use."))
                return
            }
            _reviewOrApply(summary, token, options)
        })
        })
    }

    /// A set the user already chose by name (`options.confirmed`: the welcome
    /// window, the "no rules yet" offer) goes on to the service at once: the
    /// dry run above still checked it and a refusal is told, only the review
    /// window is not shown a second time. Any other load opens the review.
    function _reviewOrApply(summary, token, options) {
        root.pendingPresetImportState = Object.assign({}, root.pendingPresetImportState, {
            summary: summary,
            confirmationToken: token
        })
        if (options && options.confirmed === true) {
            _executePresetImportActivation(token)
            return
        }
        root.reviewDiffDialog.summary = summary
        // Per-principal and non-elevated: no administrator banner.
        root.reviewDiffDialog.lacksElevation = false
        root.reviewDiffDialog.sessionElevated = false
        // A drift preview may have left the dialog read-only.
        root.reviewDiffDialog.readOnly = false
        root.reviewDiffDialog.open()
    }

    /// Execute path for PresetImport. Driven by the
    /// single-step ReviewDiffDialog's Apply; the
    /// `_activeReviewKind` flag routes the apply callback here.
    function _executePresetImportActivation(token) {
        if (!root.bridgeAvailable) return
        if (!root.reviewFlowController._guardMutationElevation()) return
        var st = root.pendingPresetImportState
        var before = commentEditor ? Rules.mergeKeysOf(root.rulesModel) : null
        var activate = function(snapshot) {
            _submitPresetImportActivation(token, st, {
                checkpoint: snapshot && snapshot.checkpoint, keysBefore: before
            })
        }
        if (commentEditor) commentEditor.beginCommentEdit(false, activate)
        else activate(null)
    }

    function _submitPresetImportActivation(token, st, commentContext) {
        var payload = {
            "include-child-processes": false,
            // Must match the dry-run flag so the assembled content hash dedups
            // to the candidate built during preview. The toggle lives in
            // Settings (not the review dialog), so it can't change mid-flow.
            "import-only-active": root.importOnlyActiveSession,
            "correlation-id": st.correlationId
        }
        if (String(st.targetRoute) === "both") {
            // Both-routes variant (wizard, country preset,
            // builtin demo). Replay the same primary+secondary bytes
            // captured during dry-run so the server side gets a payload
            // that decodes to `PresetImportTarget::BothRoutes`.
            if (st.primaryBytesB64) payload["primary-bytes-b64"] = st.primaryBytesB64
            if (st.secondaryBytesB64) payload["secondary-bytes-b64"] = st.secondaryBytesB64
        } else if (String(st.targetRoute) === "primary") {
            payload["primary-bytes-b64"] = st.bytesB64
        } else {
            payload["secondary-bytes-b64"] = st.bytesB64
        }
        var rpcCorr = nrrNativeBridge.rpcMutationSubmit(
            "preset-import", payload, false /* dryRun */, token
        )
        root.rpc.registerLongRpcCallback(rpcCorr, function(ok, p, code, msg) {
            if (!ok && code === "confirmation-expired") {
                root.reviewExpiredDialog.open()
                return
            }
            if (!ok && code === "uac-declined") {
                // Session broker — UAC dismissed; nothing imported. Retryable.
                root.statusLine = root.tr("status.activate-uac-declined",
                    "Administrator approval was cancelled — changes were not applied. " +
                    "Click Apply again to retry.")
                // Release the unsaved-changes guard (if it drove this
                // apply) without navigating; no-op for non-guard flows.
                root.reviewFlowController._resolveGuardRulesApply(false)
                return
            }
            if (!ok) {
                console.log("preset-import: activate failed:", code, msg)
                _announcePresetImportFailed(code, null)
                return
            }
            // The confirm only accepts the import; its verdict is on the
            // operation record.
            root.rpc.readMutationOutcome(p, root.rpc.settleByPreview("preset-import", payload),
                function(failure, failureArgs) {
                    if (failure === "") {
                        _completePresetImportActivation(st, commentContext)
                        return
                    }
                    console.log("preset-import: import refused:", failure)
                    // Nothing was imported: the edits flag and the file
                    // bindings keep describing what is in force.
                    _announcePresetImportFailed(failure, failureArgs)
                })
        })
    }

    // Preset import is per-principal (user-scoped, non-elevated), so a
    // `forbidden` is the mutation gate (e.g. an unacknowledged security
    // alert), not missing rights.
    function _announcePresetImportFailed(code, args) {
        var text = root.tr("status.preset-import-failed",
            "Could not load the rules: ") +
            ((typeof root.ipcErrorLabel === "function")
                ? root.ipcErrorLabel(String(code || "unknown"), args || null)
                : String(code || "unknown"))
        root.statusLine = text
        root.showNotice(root.tr("dialog.rule-set-not-applied.title", "Rule set not applied"), text)
    }

    function _completePresetImportActivation(st, commentContext) {
        // The re-parse of the same bytes captures passthrough sections for the
        // sidecar and the rules count. `skipApply`: the service fans the
        // activated revision back itself, and touching rulesModel here would
        // race with it.
        _refreshRulesAfterPresetImport(st, {
            skipApply: true,
            commentContext: commentContext,
            onComplete: function(summary) {
                var base = root.tr("status.preset-import-completed",
                    "Rules loaded from the file and applied ({count} rules).")
                    .replace("{count}", String(summary.rulesCount))
                root.statusLine = base
                    + _formatImportPassthroughSuffix(summary.passthroughByRoute)
                    + _formatNewerFormatSuffix()
                // A box, not only the status line: the load is the user's
                // action and the window that started it may have closed.
                var name = _ruleSetName(st)
                if (name !== "") {
                    root.showNotice(root.tr("dialog.rule-set-applied.title", "Rule set applied"),
                        Plurals.counted(root.tr, "dialog.rule-set-applied.body.", summary.rulesCount,
                            "«{name}»: {count} rule is now in use.",
                            "«{name}»: {count} rules are now in use.")
                            .replace("{name}", name))
                }
            }
        })
        // The in-memory rules now match what the service has.
        root.setUnsavedChanges("rules", false)
        // The import never populated rulesModel locally, so rebind the table
        // to the activated revision (idempotent with the push).
        root._refreshRulesFromService({ silent: true })
        _bindImportedSourcePaths(st)
    }

}
