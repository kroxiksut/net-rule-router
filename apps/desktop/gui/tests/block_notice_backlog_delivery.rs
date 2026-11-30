#[path = "support/js.rs"]
mod js;
#[path = "support/qml_functions.rs"]
mod qml;

#[test]
fn queued_backlog_is_not_acknowledged_until_its_window_is_visible() {
    let functions = qml::functions(
        "Tray.qml",
        &["_drainBlockNoticeJournal", "_showBlockNoticeBacklog"],
    );
    let program = format!(
        r#"
var tray = globalThis;
var blockNoticesSupported = true, showNotifications = true, notifyBlockNotices = true;
var bridgeAvailable = true, effectiveHideBlockNoticeAddresses = true, _promptAutoRetireMs = 300000;
var _blockNoticeBacklogRequestSerial = 0;
var Pure = {{ blockNoticeBacklog: function(entries) {{ return entries[0] }}, displayText: String }};
var Plurals = {{ counted: function() {{ return "1 blocked" }} }};
function tr(key, fallback) {{ return fallback }}
function _noticeMuteAction() {{ return null }}
function _escapeMarkup(s) {{ return s }}
var queued, visible = false, acks = [], callbacks = {{}};
function _offerNotice(kind, queueKind, show) {{ queued = show }}
function _presentPrompt(config) {{ return visible }}
var rpc = {{
    rpcBlockNoticeJournalList: function() {{ return "list" }},
    rpcBlockNoticeJournalAck: function(p) {{ acks.push(p["through-id"]); return "ack" }},
    registerRpcCallback: function(id, f) {{ callbacks[id] = f }}
}};
{functions}
_drainBlockNoticeJournal();
callbacks.list(true, {{entries:[{{throughId:29,count:1,shown:[],more:0}}]}});
console.log(acks.length === 0 && typeof queued === "function");
queued();
console.log(acks.length === 0);
visible = true;
queued();
console.log(acks.length === 1 && acks[0] === 29);
"#
    );
    assert_eq!(js::run_js(&program), "true\ntrue\ntrue\n");
}

#[test]
fn an_older_list_reply_cannot_replace_a_newer_queued_backlog() {
    let functions = qml::functions(
        "Tray.qml",
        &["_drainBlockNoticeJournal", "_showBlockNoticeBacklog"],
    );
    let program = format!(
        r#"
var tray = globalThis;
var blockNoticesSupported = true, showNotifications = true, notifyBlockNotices = true;
var bridgeAvailable = true, effectiveHideBlockNoticeAddresses = true, _promptAutoRetireMs = 300000;
var _blockNoticeBacklogRequestSerial = 0;
var Pure = {{blockNoticeBacklog:function(entries) {{return entries[0]}}}};
var Plurals = {{counted:function() {{return "1 blocked"}}}};
function tr(key, fallback) {{return fallback}}
function _noticeMuteAction() {{return null}}
var queued, nextList = 0, callbacks = {{}}, acks = [];
function _offerNotice(kind, queueKind, show) {{queued = show}}
function _presentPrompt(config) {{return true}}
var rpc = {{
    rpcBlockNoticeJournalList:function() {{return "list" + (++nextList)}},
    rpcBlockNoticeJournalAck:function(p) {{acks.push(p["through-id"]); return "ack"}},
    registerRpcCallback:function(id, f) {{callbacks[id] = f}}
}};
{functions}
_drainBlockNoticeJournal();
_drainBlockNoticeJournal();
callbacks.list2(true, {{entries:[{{throughId:35,count:1,shown:[],more:0}}]}});
callbacks.list1(true, {{entries:[{{throughId:29,count:1,shown:[],more:0}}]}});
queued();
console.log(acks.length === 1 && acks[0] === 35);
"#
    );
    assert_eq!(js::run_js(&program), "true\n");
}

#[test]
fn failed_ack_keeps_backlog_and_retry_cannot_delete_newer_or_other_users_rows() {
    let functions = qml::functions(
        "Tray.qml",
        &["_drainBlockNoticeJournal", "_showBlockNoticeBacklog"],
    );
    let program = format!(
        r#"
var tray = globalThis;
var blockNoticesSupported = true, showNotifications = true, notifyBlockNotices = true;
var bridgeAvailable = true, effectiveHideBlockNoticeAddresses = true, _promptAutoRetireMs = 300000;
var _blockNoticeBacklogRequestSerial = 0;
var Pure = {{blockNoticeBacklog:function(entries) {{return entries.length ? {{throughId:entries[entries.length-1].id,count:entries.length,shown:[],more:0}} : null}}}};
var Plurals = {{counted:function() {{return "1 blocked"}}}};
function tr(key, fallback) {{return fallback}}
function _noticeMuteAction() {{return null}}
console.warn = function() {{}};
var queued, callbacks = {{}}, request = 0, acks = [];
var rows = [{{sid:"alice",id:29}}, {{sid:"bob",id:28}}];
function _offerNotice(kind, queueKind, show) {{queued = show}}
function _presentPrompt(config) {{return true}}
var rpc = {{
    rpcBlockNoticeJournalList:function() {{return "list" + (++request)}},
    rpcBlockNoticeJournalAck:function(p) {{acks.push(p["through-id"]); return "ack"}},
    registerRpcCallback:function(id, f) {{callbacks[id] = f}}
}};
{functions}
_drainBlockNoticeJournal();
callbacks.list1(true, {{entries:[rows[0]]}});
console.log(acks.length === 0);
queued();
callbacks.ack(false, null, "offline", "");
console.log(rows.length === 2 && acks[0] === 29);
_drainBlockNoticeJournal();
callbacks.list2(true, {{entries:[rows[0]]}});
rows.push({{sid:"alice",id:30}});
queued();
rows = rows.filter(function(row) {{return row.sid !== "alice" || row.id > acks[1]}});
callbacks.ack(true, {{acknowledged:1}});
console.log(acks.length === 2 && acks[1] === 29 && rows.length === 2
    && rows.some(function(row) {{return row.sid === "alice" && row.id === 30}})
    && rows.some(function(row) {{return row.sid === "bob" && row.id === 28}}));
"#
    );
    assert_eq!(js::run_js(&program), "true\ntrue\ntrue\n");
}

#[test]
fn a_muted_or_evicted_queued_backlog_is_not_acknowledged_as_shown() {
    let functions = qml::functions(
        "Tray.qml",
        &[
            "_drainBlockNoticeJournal",
            "_showBlockNoticeBacklog",
            "_offerNotice",
            "_presentOrQueue",
        ],
    );
    let queue = qml::functions("lib/pure.js", &["noticeQueueWith"]);
    let program = format!(
        r#"
var tray = globalThis;
var blockNoticesSupported = true, showNotifications = true, notifyBlockNotices = true;
var bridgeAvailable = true, effectiveHideBlockNoticeAddresses = true, _promptAutoRetireMs = 300000;
var _blockNoticeBacklogRequestSerial = 0, _noticeQueue = [], _noticeQueueCap = 1, _noticeSite = "";
var promptWindow = {{visible:true}}, muted = false, callbacks = {{}}, acks = [];
{queue}
var Pure = {{noticeQueueWith:noticeQueueWith,blockNoticeBacklog:function(entries) {{return entries[0]}}}};
var Plurals = {{counted:function() {{return "1 blocked"}}}};
function tr(key, fallback) {{return fallback}}
function _noticeMuteAction() {{return null}}
function _whenNoticeAllowed(kind, proceed) {{if (!muted) proceed()}}
function _noticeMutedNow(kind) {{return muted}}
function _scheduleDrain() {{}}
function _presentPrompt(config) {{return true}}
var rpc = {{
    rpcBlockNoticeJournalList:function() {{return "list"}},
    rpcBlockNoticeJournalAck:function(p) {{acks.push(p["through-id"]); return "ack"}},
    registerRpcCallback:function(id, f) {{callbacks[id] = f}}
}};
{functions}
var output = console.log;
console.log = function() {{}};
_drainBlockNoticeJournal();
callbacks.list(true, {{entries:[{{throughId:29,count:1,shown:[],more:0}}]}});
_presentOrQueue("other", function() {{}});
console.log = output;
console.log(acks.length === 0 && _noticeQueue.length === 1 && _noticeQueue[0].kind === "other");
muted = true;
_drainBlockNoticeJournal();
callbacks.list(true, {{entries:[{{throughId:29,count:1,shown:[],more:0}}]}});
console.log(acks.length === 0 && _noticeQueue[0].kind === "other");
"#
    );
    assert_eq!(js::run_js(&program), "true\ntrue\n");
}

#[test]
fn main_window_does_not_ack_an_unseen_card_in_the_notification_centre() {
    let source = qml::read("Main.qml");
    let mut functions = qml::function_source(&source, "_drainBlockNoticeJournal");
    let visible = if source.contains("function _onBacklogCardVisible(") {
        qml::function_source(&source, "_onBacklogCardVisible")
    } else {
        "function _onBacklogCardVisible(id) {}".to_string()
    };
    functions.push_str(&visible);
    let program = format!(
        r#"
var blockNoticesSupported = true, bridgeAvailable = true;
var Pure = {{blockNoticeBacklog:function(entries) {{return entries[0]}}}};
var notificationsController = {{noticeKindEnabled:function() {{return true}}}};
var callbacks = {{}}, acks = [], admit, _blockNoticeBacklogAcks = {{}};
var notificationCenterPopup = {{visible:false}};
function _addBlockNoticeBacklogCard(summary, done) {{ admit = done }}
var rpcTransport = {{
    rpcBlockNoticeJournalList:function() {{return "list"}},
    rpcBlockNoticeJournalAck:function(p) {{acks.push(p["through-id"]); return "ack"}},
    registerRpcCallback:function(id, f) {{callbacks[id] = f}}
}};
{functions}
_drainBlockNoticeJournal();
callbacks.list(true, {{entries:[{{throughId:29}}]}});
console.log(acks.length === 0 && typeof admit === "function");
if (admit) admit(true);
console.log(acks.length === 0);
_onBacklogCardVisible("block-notice-backlog:29");
console.log(acks.length === 1 && acks[0] === 29);
"#
    );
    assert_eq!(js::run_js(&program), "true\ntrue\ntrue\n");
}

#[test]
fn a_closed_or_scrolled_away_notification_is_not_yet_visible() {
    let source = qml::read("components/NotificationCenterPopup.qml");
    let function = if source.contains("function _backlogCardFullyVisible(") {
        qml::function_source(&source, "_backlogCardFullyVisible")
    } else {
        "function _backlogCardFullyVisible(card) { return true }".to_string()
    };
    let program = format!(
        r#"
var root = {{visible:false,ownerRoot:{{active:true,visible:true}}}}, view = {{contentY:100,height:100}};
{function}
var card = {{visible:true,y:110,height:40}};
console.log(!_backlogCardFullyVisible(card));
root.visible = true;
console.log(_backlogCardFullyVisible(card));
card.y = 80;
console.log(!_backlogCardFullyVisible(card));
card.y = 180;
console.log(!_backlogCardFullyVisible(card));
card.y = 210;
console.log(!_backlogCardFullyVisible(card));
card.y = 110;
root.ownerRoot.active = false;
console.log(!_backlogCardFullyVisible(card));
root.ownerRoot.active = true;
root.ownerRoot.visible = false;
console.log(!_backlogCardFullyVisible(card));
"#
    );
    assert_eq!(
        js::run_js(&program),
        "true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n"
    );
}

#[test]
fn main_admission_waits_for_mute_and_does_not_ack_a_rejected_notice() {
    let functions = qml::functions(
        "flows/NotificationsController.qml",
        &[
            "noticeKindEnabled",
            "_addPushNoticeUnlessMuted",
            "_addPushNotice",
        ],
    );
    let program = format!(
        r#"
var notificationsController = globalThis;
var muted = false, callbacks = {{}}, settled = [], _pushNotices = [];
var Pure = {{noticeKindMuted:function() {{return muted}}}};
var root = {{bridgeAvailable:true, prefs:{{}}, noticeLedger:{{isDecided:function() {{return false}}}}, rpc:{{
    rpcBlockNoticeMutesList:function() {{return "mutes"}},
    registerRpcCallback:function(id, f) {{callbacks[id] = f}}
}}}};
{functions}
function done(ok) {{settled.push(ok)}}
_addPushNoticeUnlessMuted("block-notice-backlog", {{id:"a",kind:"block-notice"}}, null, done);
console.log(settled.length === 0 && _pushNotices.length === 0);
callbacks.mutes(true, {{mutes:[]}});
console.log(settled.length === 1 && settled[0] === true && _pushNotices.length === 1);
root.prefs.notifyBlockNotices = false;
_addPushNoticeUnlessMuted("block-notice-backlog", {{id:"b",kind:"block-notice"}}, null, done);
callbacks.mutes(true, {{mutes:[]}});
console.log(settled[1] === false && _pushNotices.length === 1);
muted = true;
_addPushNoticeUnlessMuted("block-notice-backlog", {{id:"c",kind:"block-notice"}}, null, done);
callbacks.mutes(true, {{mutes:[]}});
console.log(settled[2] === "muted" && _pushNotices.length === 1);
"#
    );
    assert_eq!(js::run_js(&program), "true\ntrue\ntrue\ntrue\n");
}
