#[path = "support/js.rs"]
mod js;
#[path = "support/qml_functions.rs"]
mod qml;

#[test]
fn retired_dns_popup_stays_quiet_across_resolver_rotation_and_service_reconnect() {
    let functions = qml::functions(
        "Tray.qml",
        &[
            "_onPromptRetired",
            "_blockNoticeListIsCurrent",
            "_quietShownBlockNotices",
            "_blockNoticeQuietKey",
            "_blockNoticeQuiet",
            "_showBlockNoticeBatch",
        ],
    );
    let program = format!(
        r#"
var now = 1000000;
Date.now = function() {{ return now }};
var tray = globalThis;
var _blockNoticeQuietUntil = {{}};
var _blockNoticeQuietMs = 3600000;
var _blockNoticeListSerial = 7;
var promptWindow = {{presentationSerial:7}};
var drain = 0;
var shown = [];
function _scheduleDrain() {{ drain += 1 }}
function _scheduleBlockNoticeBatch() {{}}
function _renderBlockNotice() {{ shown = _blockNoticeShown.slice() }}
function entry(destination, app, reason) {{
    return {{ destination:destination, app:app, reason:reason }};
}}
var first = entry("192.0.2.53", "chrome.exe", "dns-lockdown");
var rotated = entry("192.0.2.54", "chrome.exe", "dns-lockdown");
var unfamiliar = entry("192.0.2.54", "", "dns-lockdown");
var other = entry("192.0.2.54", "firefox.exe", "dns-lockdown");
var deny = entry("192.0.2.54", "chrome.exe", "blocked-by-rule");
var _blockNoticeShown = [first, deny];
var _blockNoticeBatch = [];
{functions}
_onPromptRetired();
now += 61000;
// A new service session may emit fresh notice IDs for both destinations.
_blockNoticeBatch = [first, rotated, unfamiliar, other, deny];
_showBlockNoticeBatch();
console.log(shown.length === 3 && shown[0] === unfamiliar && shown[1] === other && shown[2] === deny);
_blockNoticeBatch = [rotated];
_showBlockNoticeBatch();
console.log(drain === 2 && _blockNoticeBatch.length === 0);
now += _blockNoticeQuietMs;
_blockNoticeBatch = [rotated];
_showBlockNoticeBatch();
console.log(shown.length === 1 && shown[0] === rotated);
"#
    );
    assert_eq!(js::run_js(&program), "true\ntrue\ntrue\n");
}

#[test]
fn a_reopened_dns_episode_counts_toward_the_popup_without_extending_its_lifetime() {
    let tray = qml::functions(
        "Tray.qml",
        &[
            "_rememberBlockNotice",
            "_foldBlockNotice",
            "_renderBlockNotice",
            "_blockNoticeQuietKey",
        ],
    );
    let prompt = qml::functions("components/TrayPromptWindow.qml", &["replaceContent"]);
    let program = format!(
        r#"
var _blockNoticeGroupableReasons = ["dns-lockdown"];
var _blockNoticeBatchCap = 64;
var _blockNoticeShown = [{{destination:"192.0.2.53",app:"chrome.exe",
    reason:"dns-lockdown",attempts:1,launchedBy:[]}}];
var Pure = {{groupBlockNotices:function() {{ return [{{key:"dns"}}] }}}};
function _blockNoticeListOnScreen() {{ return true }}
function _singleBlockNoticeConfig(entry) {{ return {{attempts:entry.attempts}} }}
{tray}
var visible = true;
var _settled = false;
var items = [];
var _checked = [];
var restarts = 0;
var currentCount = 0;
Object.defineProperty(globalThis, "_retireRestart", {{
    get:function() {{ return false }},
    set:function(value) {{ if (value) restarts += 1 }}
}});
function _applyContent(config) {{ currentCount = config.attempts }}
var placeTimer = {{restart:function() {{}}}};
{prompt}
var promptWindow = {{presentationSerial:7, replaceContent:replaceContent}};
var output = console.log;
console.log = function() {{}};
_rememberBlockNotice({{destination:"192.0.2.53",app:"chrome.exe",
    reason:"dns-lockdown",attempts:1,launchedBy:[]}});
console.log = output;
console.log(currentCount === 2);
console.log(restarts === 0);
"#
    );
    assert_eq!(js::run_js(&program), "true\ntrue\n");
}
