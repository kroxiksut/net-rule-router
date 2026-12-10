#![allow(clippy::expect_used)]

//! A rule's comment is kept beside the rules, so a file loaded over a set the
//! user had before must replace the comments that set left behind: loading the
//! English demo set and then the Russian one showed Russian rules under English
//! notes until a full reset. A merge keeps the notes of the rules it already
//! had, and a rule deleted and applied takes its note with it — even when it
//! was the last one. Runs the controllers' own functions against a stand-in.

#[path = "support/js.rs"]
mod js;
#[path = "support/qml_functions.rs"]
mod qml_functions;

const IMPORT: &[&str] = &[
    "_refreshRulesAfterPresetImport",
    "_writeImportedComments",
    "_completePresetImportActivation",
];

const STAND_IN: &str = r#"
function say(line) { console.log(line) }
var answers = [];
function answerAll() { var a = answers; answers = []; for (var i = 0; i < a.length; i += 1) a[i](true, {}) }
function model(rows) { return { rows: rows, count: rows.length, get: function(i) { return this.rows[i] } } }
var bridgeAvailable = true, _bridgeReady = true;
var sequence = 0, versions = {}, replies = {}, _commentRequests = [];
var manualListReply;
var _rulesNavigationReadGeneration = 0, _rulesLocalEditGeneration = 0, _offlineRulesPendingPush = false;
var unsavedChangesRegistry = {};
function recordWrite(key, comment) {
    stored[key] = comment;
    say("write " + key + " = '" + comment + "'");
}
var nrrNativeBridge = {
    rpcSidecarCommentWrite: function(type, value, route, comment) {
        if (failWrite) return "failure";
        var key = type + "|" + value + "|" + route;
        versions[key] = ++sequence;
        recordWrite(key, comment); return "w"
    },
    rpcSidecarCommentCheckpoint: function(includeComments) {
        replies.checkpoint = { checkpoint: { sequence: ++sequence },
            comments: includeComments ? Object.assign({}, stored) : {} };
        return "checkpoint";
    },
    rpcSidecarCommentCommit: function(checkpoint, entries) {
        if (failCommit) return "failure";
        var changed = 0, conflicts = 0;
        for (var i = 0; i < entries.length; i += 1) {
            var e = entries[i];
            var key = e.type + "|" + e.value + "|" + e.route;
            if (versions[key] > checkpoint.sequence) { conflicts += 1; continue }
            if ((stored[key] || "") !== e.comment) {
                recordWrite(key, e.comment); changed += 1;
            }
            versions[key] = checkpoint.sequence;
        }
        replies.commit = { changed: changed, conflicts: conflicts };
        return "commit";
    },
    rpcSidecarCommentGc: function(active) { say("sweep keeps " + active.length); return "gc" },
    rpcRulesList: function() { return "fresh-rules" },
    rpcSidecarCommentReadAll: function() { return "read" },
    rpcSidecarPendingApplyClear: function() { return "c" }
};
// What the comment store holds; a read of it answers at once.
var stored = {};
var failCommit = false, failWrite = false;
var rpc = { registerRpcCallback: function(corr, callback) {
    if (corr === "read") callback(true, { comments: stored });
    else if (corr === "fresh-rules") manualListReply = callback;
    else if (corr === "checkpoint") callback(true, replies[corr]);
    else if (corr === "commit") answers.push(function() { callback(true, replies[corr]) });
    else if (corr === "failure") answers.push(function() { callback(false, null, "failed") });
    else answers.push(callback)
} };
var rpcTransport = rpc;
var _rulesCommentRead = null, _pendingRuleCommentWrites = {};
var ruleEditSupport = { writeComment: writeComment, commentEditMessage: commentEditMessage,
    serviceRowToModelRow: function(row) { return row } };
var commentEditor = { beginCommentEdit: beginCommentEdit, commitCommentEdit: commitCommentEdit,
    commentEditMessage: commentEditMessage };
var rulesModel = model([]);
var parsed = {};
function _parseCanonicalRulesAsync(text, route, startId, callback) {
    callback({ rows: parsed[route] || [], passthrough: [], duplicateSections: [] })
}
function _writeImportedPassthrough() {}
function _bindImportedSourcePaths() {}
function _formatImportPassthroughSuffix() { return "" }
function _formatNewerFormatSuffix() { return "" }
function _ruleSetName() { return "" }
var Qt = { callLater: function() {} };
var root = {
    tr: function(key, fallback) { return fallback },
    statusLine: "",
    rulesModel: rulesModel,
    unsavedChangesRegistry: {},
    pendingReviewState: { adminBaseline: false },
    prefs: {},
    _b64ToUtf8: function(text) { return text },
    _sidecarWriteCommentForRow: function(row, answered) { _sidecarWriteCommentForRow(row, answered) },
    _gcSidecarCommentOrphans: function(applied) { _gcSidecarCommentOrphans(applied) },
    _overlaySidecarCommentsOntoRulesModel: function() { say("table re-reads the comments") },
    _refreshRulesFromService: function() { say("table re-reads the rules") },
    _captureRulesDirtyBaseline: function() {},
    setUnsavedChanges: function() {},
    showNotice: function(title, body) { say("notice " + title + ": " + body) },
    rpc: rpc,
    boundFilesController: { _reconcileBoundFileDirty: function() {}, _persistBoundFilesAfterApply: function() {} },
    driftController: { _driftCaptureServiceBaseline: function() {}, _driftRecheckNow: function() {} }
};
var host = root;
function tr(key, fallback) { return root.tr(key, fallback) }
function showNotice(title, body) { root.showNotice(title, body) }
function _resolveGuardRulesApply() {}
function row(type, value, route, comment) {
    return { ruleType: type, matchValue: value, targetRoute: route, comment: comment, enabled: true }
}
"#;

fn rules_js() -> String {
    let body: String = qml_functions::read("lib/rules.js")
        .lines()
        .filter(|line| !line.trim_start().starts_with('.'))
        .collect::<Vec<_>>()
        .join("\n");
    format!("{body}\nvar Rules = globalThis;\n")
}

fn run(scenario: &str) -> String {
    js::run_js(&format!(
        "{}\n{STAND_IN}\n{}\n{}\n{}\n{}\n{}\n{scenario}\n",
        rules_js(),
        qml_functions::functions(
            "flows/RuleEditSupport.qml",
            &[
                "writeComment",
                "_queueCommentRequest",
                "beginCommentEdit",
                "commitCommentEdit",
                "commentEditMessage"
            ]
        ),
        qml_functions::functions(
            "Main.qml",
            &[
                "_sidecarWriteCommentForRow",
                "_gcSidecarCommentOrphans",
                "manualGcSidecarCommentOrphans",
            ]
        ),
        qml_functions::functions("flows/PresetImportController.qml", IMPORT),
        qml_functions::functions(
            "components/TrayRuleWindow.qml",
            &[
                "_loadRowsForCommentEdit",
                "_submit",
                "_send",
                "_succeeded",
                "undoAddition"
            ]
        ),
        qml_functions::functions(
            "flows/ReviewFlowController.qml",
            &[
                "_activationContext",
                "_boundFilePaths",
                "_completeRulesActivation",
                "_exportFreshnessCheck",
                "_clearActivatedParkedChanges",
            ]
        ),
    ))
}

#[test]
fn a_loaded_set_replaces_the_comments_the_previous_set_left() {
    let output = run(
        "rulesModel.rows = [row('domain', 'example.com', 'primary', 'Exact FQDN')]; rulesModel.count = 1;\n\
         stored = { 'domain|example.com|primary': 'Exact FQDN', 'zone|local|primary': 'All hosts',\n\
                    'domain|same.example|secondary': 'kept' };\n\
         parsed = { primary: [row('domain', 'example.com', 'primary', 'Точное имя'),\n\
                              row('zone', 'local', 'primary', '')],\n\
                    secondary: [row('application', 'chrome.exe', 'secondary', 'Имя процесса'),\n\
                                row('domain', 'same.example', 'secondary', 'kept')] };\n\
         _completePresetImportActivation({ targetRoute: 'both', mode: 'replace',\n\
             primaryBytesB64: 'p', secondaryBytesB64: 's' });\n\
         say('-- answered');\n\
         answerAll();",
    );
    for line in [
        "write domain|example.com|primary = 'Точное имя'",
        "write zone|local|primary = ''",
        "write application|chrome.exe|secondary = 'Имя процесса'",
    ] {
        assert!(output.contains(line), "missing `{line}`:\n{output}");
    }
    assert!(
        !output.contains("same.example"),
        "a comment the store already holds is written again:\n{output}"
    );
    let answered = output.find("-- answered").expect("marker");
    let reread = output
        .rfind("table re-reads the comments")
        .expect("the table never picked up the file's comments");
    assert!(answered < reread, "{output}");
}

#[test]
fn a_merge_keeps_the_comments_of_rules_already_there() {
    let output = run(
        "rulesModel.rows = [row('domain', 'example.com', 'primary', 'mine')]; rulesModel.count = 1;\n\
         parsed = { primary: [row('domain', 'example.com', 'primary', 'theirs'),\n\
                              row('domain', 'new.example', 'primary', 'added')] };\n\
         _completePresetImportActivation({ targetRoute: 'primary', mode: 'merge', bytesB64: 'p' });\n\
         answerAll();",
    );
    assert!(!output.contains("'theirs'"), "{output}");
    assert!(
        output.contains("write domain|new.example|primary = 'added'"),
        "{output}"
    );
}

#[test]
fn an_import_delayed_by_parsing_yields_to_a_newer_comment_or_clear() {
    let output = run(r#"
        var parseReply;
        var edited = 'domain|edited.example|primary';
        var cleared = 'domain|cleared.example|primary';
        var independent = 'domain|independent.example|primary';
        stored[edited] = 'original';
        stored[cleared] = 'original';
        _parseCanonicalRulesAsync = function(text, route, startId, callback) {
            parseReply = callback;
        };
        _completePresetImportActivation({ targetRoute: 'primary', mode: 'replace', bytesB64: 'p' });
        writeComment(row('domain', 'edited.example', 'primary', 'newer'));
        writeComment(row('domain', 'cleared.example', 'primary', ''));
        answerAll();
        answerAll();
        parseReply({ rows: [row('domain', 'edited.example', 'primary', ''),
                            row('domain', 'cleared.example', 'primary', 'stale'),
                            row('domain', 'independent.example', 'primary', 'from file')],
                     passthrough: [], duplicateSections: [] });
        answerAll();
        say('final: [' + stored[edited] + '][' + (stored[cleared] || '') + '][' + stored[independent] + ']');
    "#);
    assert!(output.contains("final: [newer][][from file]"), "{output}");
    assert!(
        output.contains("Some rule comments were skipped"),
        "{output}"
    );
}

#[test]
fn an_import_with_a_failed_comment_write_tells_the_user() {
    let output = run(r#"
        failCommit = true;
        parsed = {primary: [row('domain', 'new.example', 'primary', 'from file')]};
        _completePresetImportActivation({ targetRoute: 'primary', mode: 'replace', bytesB64: 'p' });
        answerAll();
    "#);
    assert!(
        output.contains("notice Rule comments: Could not save rule comments."),
        "{output}"
    );
}

#[test]
fn a_failed_ordinary_save_names_the_comment_failure() {
    let output = run(r#"
        failWrite = true;
        var typed = row('domain', 'new.example', 'primary', 'typed note');
        _sidecarWriteCommentForRow(typed);
        answerAll();
        say('draft: ' + typed.comment);
    "#);
    assert!(
        output.contains("notice Rule comments: Could not save rule comments."),
        "{output}"
    );
    assert!(output.contains("draft: typed note"), "{output}");
}

#[test]
fn a_tray_add_waiting_for_service_does_not_replace_a_gui_comment() {
    let output = run(r#"
        var trayRuleWindow = globalThis, _rows = [], _state = '', _pendingItems = [], visible = true;
        var _commentRecoveryText = "";
        var support = Object.assign({ aceCodec: { encode: function(value) { return value } } }, commentEditor);
        var applied;
        var trayHost = {
            rulesSubmitter: { applyNow: function(json, origin, diff, done) { applied = done } },
            boundFileWriter: { mirrorServiceIntoFiles: function() {} },
            noteAddRuleOutcome: function(message) { say(message) },
        };
        function tr(k, fallback) { return fallback }
        function _loadRows(done) { done(true) }
        function _setState(value) { _state = value }
        function _closeSoon() {}
        function _releaseIfIdle() {}
        function _awaitsConfirmation() { return false }
        function _outcomeText() { return 'added' }
        function _failed(outcome) { say('apply failed: ' + outcome) }
        _submit([row('domain', 'new.example', 'primary', 'tray note')], false);
        writeComment(row('domain', 'new.example', 'primary', 'updated in GUI'));
        answerAll();
        applied(true, {});
        answerAll();
        say('final: [' + stored['domain|new.example|primary'] + ']');
        say('form state: ' + _state);
        say('recovery: ' + _commentRecoveryText);
    "#);
    assert!(output.contains("final: [updated in GUI]"), "{output}");
    assert!(
        output.contains("Some rule comments were skipped"),
        "{output}"
    );
    assert!(output.contains("form state: comment-save"), "{output}");
    assert!(output.contains("recovery: tray note"), "{output}");
}

#[test]
fn a_second_save_waits_for_the_first_to_answer() {
    let output = run(r#"
        writeComment(row('domain', 'edited.example', 'primary', 'first'));
        writeComment(row('domain', 'edited.example', 'primary', 'second'));
        say('before response');
        answerAll();
        say('after response');
        answerAll();
    "#);
    let before = output.find("before response").expect("marker");
    let second = output.find("'second'").expect("second save");
    let after = output.find("after response").expect("marker");
    assert!(before < second && second < after, "{output}");
}

#[test]
fn applying_a_table_without_rules_drops_every_comment() {
    // The sweep that runs on every re-read cannot tell an empty table from one
    // not filled yet; the apply can.
    let output = run("_gcSidecarCommentOrphans();");
    assert!(!output.contains("sweep"), "{output}");
    let output = run("_completeRulesActivation({}, null, _activationContext(false, false));");
    assert!(output.contains("sweep keeps 0"), "{output}");
}

#[test]
fn manual_cleanup_only_sweeps_an_empty_book_after_a_successful_service_read() {
    let output = run(r#"
        manualGcSidecarCommentOrphans();
        manualListReply(false, null);
        say('end failed read');
        manualGcSidecarCommentOrphans();
        manualListReply(true, { rows: [] });
    "#);
    let read = output.find("end failed read").expect("failed read marker");
    let sweep = output.find("sweep keeps 0").expect("confirmed empty sweep");
    assert!(read < sweep, "{output}");
    assert_eq!(output.matches("sweep keeps 0").count(), 1, "{output}");
}

#[test]
fn a_failed_bulk_comment_save_keeps_both_the_applied_and_remaining_lines() {
    let output = run(r#"
        failCommit = true;
        var _state = 'busy', _commentRecoveryText = '', visible = true;
        var ruleDialog = { bulkText: 'applied.example # note\nremaining.example # keep' };
        var support = commentEditor;
        var trayHost = {
            boundFileWriter: { mirrorServiceIntoFiles: function() {} },
            noteAddRuleOutcome: function(message) { say(message) },
        };
        function _setState(state) { _state = state }
        function _giveBackRemaining() { say('overwrote the original input'); return true }
        function _bulkOutcomeText() { return 'added' }
        function _awaitsConfirmation() { return false }
        var plan = { bulk: true, addedRows: [row('domain', 'applied.example', 'primary', 'note')] };
        _succeeded(plan, {sequence: 1});
        answerAll();
        say('form state: ' + _state);
        say(_commentRecoveryText);
    "#);
    assert!(!output.contains("overwrote the original input"), "{output}");
    assert!(output.contains("form state: comment-save"), "{output}");
    assert!(
        output.contains("applied.example # note\nremaining.example # keep"),
        "{output}"
    );
}
