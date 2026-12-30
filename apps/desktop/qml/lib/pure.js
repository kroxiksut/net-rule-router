.pragma library

// pure.js -- window-state-free helper library for the NetRuleRouter QML shell.
//
// CONTRACT (this is the guardrail against bloat -- do not weaken it):
//   * Every function takes ALL of its inputs as arguments and returns a value.
//   * NO window/component state: no `prefs`, no models, no `id`s, no
//     `nrrNativeBridge`, no `tr()` / localization catalog, no `window`/`root`.
//   * A helper that needs any of the above does NOT belong here -- it stays in
//     Main.qml or moves to a `flows/` module with explicit dependency injection.
//
// A `.pragma library` shares ONE stateless instance across all importers and
// cannot see the QML scope, so this contract is enforced by the runtime: any
// state-coupled code simply cannot run here. Keep it that way.
//
// Consumers: `import "lib/pure.js" as Pure` (adjust the relative depth per
// file: `"lib/pure.js"` from Main.qml, `"../lib/pure.js"` from sections/ and
// components/, `"../../lib/pure.js"` from sections/settings/).

// ---- option / section index lookups ----

function optionIndexById(options, id, fallbackIndex) {
    for (var i = 0; i < options.length; i += 1) if (options[i].id === id) return i
    return fallbackIndex
}

function optionIndexByValue(options, value, fallbackIndex) {
    var idx = options.indexOf(value)
    return idx >= 0 ? idx : fallbackIndex
}

function idxForSection(value) {
    if (value === "interfaces-routes") return 0
    if (value === "rules") return 1
    if (value === "rule-suggestions") return 2
    if (value === "rule-overlaps") return 3
    if (value === "rule-virtual-machines") return 4
    if (value === "diagnostics") return 5
    if (value === "conn-trace") return 6
    if (value === "cache") return 7
    if (value === "logs") return 8
    if (value === "outage-blocks") return 10
    return 9
}

// ---- ListModel / array access helpers ----

// `ListModel.clear()` is O(n) with a single reset notification; the old
// `while (count>0) remove(0)` was O(n^2) (every remove(0) shifts the whole
// model) AND fired n removal signals -- a real cost when clearing a ~300-row
// rules model before a re-bind. `clear()` keeps the role schema, so subsequent
// appends preserve all roles.
function clearModel(model) { model.clear() }

function modelLength(model) {
    if (!model) return 0
    if (model.length !== undefined) return model.length
    if (model.count !== undefined) return model.count
    return 0
}

function modelItem(model, index) {
    if (!model) return ""
    if (model.length !== undefined) return model[index]
    if (model.get !== undefined) return model.get(index)
    return ""
}

function comboItemText(item, textRole, textResolver, index) {
    if (textResolver) return String(textResolver(item, index))
    if (item === undefined || item === null) return ""
    if (typeof item === "object" && textRole && item[textRole] !== undefined) return String(item[textRole])
    return String(item)
}

// A combo popup as wide as its widest entry plus the indicator, never narrower
// than the closed combo. `measure(text)` and `clamp(width)` come from the
// window, which knows its font and its room.
function comboPopupWidthFor(control, model, textRole, textResolver, measure, clamp) {
    var maxWidth = measure(control.displayText)
    for (var i = 0; i < modelLength(model); i += 1) {
        var itemText = comboItemText(modelItem(model, i), textRole, textResolver, i)
        maxWidth = Math.max(maxWidth, measure(itemText))
    }
    return clamp(Math.max(control.width, maxWidth + 72))
}

// ---- menu / text formatting ----

function menuActionText(label, shortcutHint) {
    return shortcutHint && shortcutHint !== "" ? (label + "\t" + shortcutHint) : label
}

function menuTitleText(label, mnemonic) {
    return mnemonic && mnemonic !== "" ? ("&" + label) : label
}

function normalizedFontScalePercent(value) {
    var numeric = Number(value)
    if (!isFinite(numeric) || numeric <= 0) numeric = 100
    return Math.max(80, Math.min(300, Math.round(numeric / 5) * 5))
}

// Fill `{name}` from `args` and `{0}`, `{1}`… from `positional` in ONE pass:
// a value is never re-scanned, so a `{host}` or `$&` inside it stays literal.
// Values are names the service saw, so they go in through `displayText`.
// A translation left with a hole reads worse than the English line, which
// still carries the cause — so any unfilled placeholder shows `source` instead.
function formatLogLine(translated, source, args, positional) {
    var named = args || {}
    var indexed = positional || []
    var missing = false
    var filled = String(translated).replace(/\{(\w+)\}/g, function(whole, name) {
        if (Object.prototype.hasOwnProperty.call(named, name)) return displayText(named[name])
        if (/^\d+$/.test(name) && Number(name) < indexed.length) return displayText(indexed[Number(name)])
        missing = true
        return whole
    })
    return missing ? String(source) : filled
}

function formatStorageBytes(bytes) {
    var n = Number(bytes || 0)
    if (n < 1024) return n + " B"
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KiB"
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + " MiB"
    var gib = 1024 * 1024 * 1024
    if (n < gib * 1024) return (n / gib).toFixed(2) + " GiB"
    if (n < gib * 1024 * 1024) return (n / (gib * 1024)).toFixed(2) + " TiB"
    return (n / (gib * 1024 * 1024)).toFixed(2) + " PiB"
}

// Twin of `nrr_client_logic::traffic_rows::visible_traffic_rows`.
function visibleTrafficRows(rows, countVirtual) {
    var a = rows || []
    if (countVirtual === true) return a
    return a.filter(function(r) { return !r || r["role"] !== "virtual" })
}

// ---- recent rule changes ----
//
// Twin of `nrr_client_logic::recent_changes`; `recent_*.json` vectors hold the
// two together. No clock here: the caller passes the moment (Unix seconds)
// and the reader's offset from UTC at that moment, in minutes east
// (`-new Date(ms).getTimezoneOffset()`).

function _recentFloorDiv(a, b) { return Math.floor(a / b) }
function _recentMod(a, b) { return a - b * Math.floor(a / b) }

// Unix seconds the period ("hour" | "today" | "week") starts at.
function recentPeriodSince(period, now, offsetMinutes) {
    var n = Number(now || 0)
    var off = Number(offsetMinutes || 0) * 60
    if (period === "hour") return n - 3600
    if (period === "week") return n - 7 * 86400
    var local = n + off
    return local - _recentMod(local, 86400) - off
}

function _recentLocalDay(at, offsetMinutes) {
    var local = Number(at || 0) + Number(offsetMinutes || 0) * 60
    return { day: _recentFloorDiv(local, 86400),
             minute: _recentFloorDiv(_recentMod(local, 86400), 60) }
}

function _recentTwo(n) { return (n < 10 ? "0" : "") + String(n) }

function _recentClock(minute) {
    return _recentTwo(_recentFloorDiv(minute, 60)) + ":" + _recentTwo(minute % 60)
}

// Day and month of a day number (days since 1970-01-01).
function _recentDayMonth(days) {
    var z = days + 719468
    var era = _recentFloorDiv(z, 146097)
    var doe = z - era * 146097
    var yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524)
        - Math.floor(doe / 146096)) / 365)
    var doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100))
    var mp = Math.floor((5 * doy + 2) / 153)
    var day = doy - Math.floor((153 * mp + 2) / 5) + 1
    var month = mp < 10 ? mp + 3 : mp - 9
    return { day: day, month: month }
}

// `14.10 14:32`: the date always shown.
function recentChangeStamp(at, offsetMinutes) {
    var local = _recentLocalDay(at, offsetMinutes)
    var dm = _recentDayMonth(local.day)
    return _recentTwo(dm.day) + "." + _recentTwo(dm.month) + " " + _recentClock(local.minute)
}

// `14:32` today, `yesterday` with `{time}` filled the day before, the stamp
// otherwise.
function recentChangeTime(at, atOffsetMinutes, now, nowOffsetMinutes, yesterday) {
    var local = _recentLocalDay(at, atOffsetMinutes)
    var today = _recentLocalDay(now, nowOffsetMinutes).day
    if (local.day === today) return _recentClock(local.minute)
    if (local.day + 1 === today) {
        return String(yesterday || "").split("{time}").join(_recentClock(local.minute))
    }
    return recentChangeStamp(at, atOffsetMinutes)
}

// ---- glyphs / external links ----

function sectionGlyph(sectionId) {
    if (sectionId === "interfaces-routes") return "◎"
    if (sectionId === "rules") return "⌕"
    if (sectionId === "diagnostics") return "⚕"
    if (sectionId === "logs") return "☰"
    if (sectionId === "settings") return "⚙"
    return "□"
}

// The Settings categories, in display order. Lives here because two unrelated
// surfaces need the same list — the navigation sidebar renders it, the Settings
// section keys its lazy content loaders off the ids — and the sidebar cannot
// read it off the section, which is only instantiated once Settings opens.
// Labels stay as (key, fallback) pairs: a `.pragma library` has no `tr()`.
// `icon` names an asset under assets/icons/ui/ (ui-hc/ mirrors it). Empty
// string means no existing icon fits the category closely enough — leave it
// unmarked rather than force a loose match. "Updates" is listed only when the
// build carries the release check (`context.updateCheckAvailable`).
function settingsCategories(updateCheckAvailable) {
    var all = [
        { id: "application", key: "settings.category.application", fallback: "Application", icon: "settings" },
        { id: "notifications", key: "settings.category.notifications", fallback: "Notifications", icon: "bell" },
        { id: "diagnostics", key: "settings.group.logs-diagnostics", fallback: "Logs and diagnostics", icon: "diagnostics" },
        { id: "traffic", key: "settings.traffic.category", fallback: "Traffic statistics", icon: "traffic-in" },
        { id: "routing", key: "settings.group.routing-behavior", fallback: "Routing behavior", icon: "routing" },
        { id: "browser-extension", key: "settings.browser-extension.title", fallback: "Browser extension", icon: "browser-extension" },
        { id: "service", key: "settings.service.title", fallback: "Service management", icon: "shield" },
        { id: "presets", key: "settings.category.presets", fallback: "Rules and settings files", icon: "load-list" },
        { id: "experimental", key: "settings.group.experimental", fallback: "Experimental", icon: "experimental" },
        { id: "updates", key: "settings.group.updates", fallback: "Updates", icon: "download" }
    ]
    return updateCheckAvailable === true
        ? all : all.filter(function(c) { return c.id !== "updates" })
}

// Schemes the app hands to the OS for a URL it did not build: an about-payload,
// a third-party manifest, a preference, a link inside a translation.
// `Qt.openUrlExternally` launches whatever the platform registered, and a
// `file:` URL to a program runs it, so only the web passes here; a folder goes
// goes through `ownFolderPath` and the bridge's `openFolder`.
var EXTERNAL_URL_SCHEMES = ["http://", "https://"]

function isOpenableExternalUrl(url) {
    var s = String(url || "")
    for (var i = 0; i < EXTERNAL_URL_SCHEMES.length; i++) {
        if (s.toLowerCase().indexOf(EXTERNAL_URL_SCHEMES[i]) === 0) return true
    }
    return false
}

// The start page of the offline documentation the launcher found beside the
// program: a local `.html` page under a `docs` folder, which the OS opener
// hands to the browser. No share, query, fragment or parent step.
function isOwnDocsPageUrl(url) {
    var s = String(url || "")
    if (s.toLowerCase().indexOf("file:///") !== 0) return false
    var path = s.substring(8)
    return path !== "" && path.charAt(0) !== "/" && path.charAt(0) !== "\\"
        && path.indexOf("?") < 0 && path.indexOf("#") < 0 && path.indexOf("\\") < 0
        && ("/" + path + "/").indexOf("/../") < 0
        && /\/docs\/[a-z]+\/index\.html$/.test(path)
}

// `allowOwnDocsPage` lets Help > Documentation through the same one door.
function openExternalUrl(url, allowOwnDocsPage) {
    if (isOpenableExternalUrl(url) || (allowOwnDocsPage === true && isOwnDocsPageUrl(url)))
        Qt.openUrlExternally(String(url))
}

// The documentation start page for `language` among the launcher's
// `{ <language>: url }`, English where that language has none.
function docsPageUrl(urls, language) {
    var known = urls || {}
    return String(known[language] || known.en || "")
}

// A local folder URL the window computed itself, never one from a payload or
// a translation: absolute, on this machine (no `file:////host` share), with no
// query or fragment. Only the shape: the bridge's `openFolder` opens nothing
// but an existing directory.
function isOwnFolderUrl(url) {
    var s = String(url || "")
    if (s.toLowerCase().indexOf("file:///") !== 0) return false
    var path = s.substring(8)
    return path !== "" && path.charAt(0) !== "/" && path.charAt(0) !== "\\"
        && path.indexOf("?") < 0 && path.indexOf("#") < 0
}

// The tray's notice queue after `entry` ({ kind, show, user }) arrives: one
// notice per kind, the newest kept; the user's own picks go ahead of background
// notices in their order and are never the ones `cap` drops.
function noticeQueueWith(queue, entry, cap) {
    var queued = []
    var old = queue || []
    for (var i = 0; i < old.length; i += 1) {
        if (old[i].kind !== entry.kind) queued.push(old[i])
    }
    if (entry.user === true) {
        var at = 0
        while (at < queued.length && queued[at].user === true) at += 1
        queued.splice(at, 0, entry)
    } else {
        queued.push(entry)
    }
    while (queued.length > cap) {
        var drop = -1
        for (var j = 0; j < queued.length && drop < 0; j += 1) {
            if (queued[j].user !== true) drop = j
        }
        if (drop < 0) break
        queued.splice(drop, 1)
    }
    return queued
}

// The notice settings the window publishes in the presence file, which any
// process of the user can rewrite: anything but an object gives null, and each
// field falls back to its default instead of breaking the tray.
function trayNoticePrefsOf(raw) {
    if (!raw || typeof raw !== "object" || raw instanceof Array) return null
    var opacity = parseInt(raw.trayNoticeOpacityPercent)
    return {
        showNotifications: raw.showNotifications !== false,
        notifySuggestionChanges: raw.notifySuggestionChanges !== false,
        notifyBlockNotices: raw.notifyBlockNotices !== false,
        notifyRuleDuplicates: raw.notifyRuleDuplicates !== false,
        hideBlockNoticeAddresses: raw.hideBlockNoticeAddresses === true,
        trayNoticeOpacityPercent: isNaN(opacity) ? 100 : Math.max(40, Math.min(100, opacity))
    }
}

// The text size and font the window publishes in the presence file, so the
// tray's windows follow them. Any process of the user can rewrite that file:
// anything but an object gives null, an unknown font the system one.
var TRAY_SYSTEM_FONTS = ["system-default", "segoe-ui", "arial", "tahoma", "verdana"]
function trayAppearanceOf(raw) {
    if (!raw || typeof raw !== "object" || raw instanceof Array) return null
    var font = String(raw.systemFont || "")
    return {
        fontScalePercent: normalizedFontScalePercent(raw.fontScalePercent),
        systemFont: TRAY_SYSTEM_FONTS.indexOf(font) >= 0 ? font : "system-default"
    }
}

// The local path behind an own folder URL, "" for anything else.
function ownFolderPath(url) {
    return isOwnFolderUrl(url) ? localPathFromFileUrl(url) : ""
}

// `file:` URL of a local directory path in either spelling.
function localFolderUrl(path) {
    var fwd = String(path || "").replace(/\\/g, "/")
    if (fwd === "") return ""
    return fwd.charAt(0) === "/" ? "file://" + fwd : "file:///" + fwd
}

// The page the compatibility banner offers. A user/administrator override wins
// when it is set and openable; otherwise the project's own releases page.
function updatesPageUrl(prefs, about) {
    var override = String((prefs || {}).updatePageUrl || "")
    if (isOpenableExternalUrl(override)) return override
    var base = String((about || {}).projectUrl || "")
    return base === "" ? "" : base + "/releases"
}

// ---- filesystem path containment ----

// Case-insensitive, separator-normalised "is `path` inside `dir`?" test.
// Windows paths reach the GUI in both slash flavours (bridge vs folder
// picker), so both sides are normalised before the prefix compare. The
// trailing separator on `dir` is mandatory in the compare so `C:/rules-x`
// is NOT reported as living under `C:/rules`.
function isPathUnderDir(path, dir) {
    var norm = function(p) {
        return String(p || "").replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase()
    }
    var p = norm(path)
    var d = norm(dir)
    if (p === "" || d === "") return false
    return p === d || p.indexOf(d + "/") === 0
}

// ---- rules-file binding ----

// Which file on disk backs `route` ("primary" | "secondary") according to what
// the user's own actions put on record. Priority:
//   1. a remembered path INSIDE the user's own rule-set folder (save target
//      first, then load source, then the launch opt-in);
//   2. the explicit "open these rules on next launch" opt-in;
//   3. where the current rules were loaded from;
//   4. the save-target binding, for prefs written before (3) existed.
// Returns "" when the user has bound no file at all.
//
// Lives here so the main window and the tray answer this question with ONE
// implementation: the tray has no `prefs` object of its own but resolves the
// same fields out of the snapshot the window publishes.
function rememberedRulesPathFor(prefs, route, userPresetsDir) {
    var p = prefs || {}
    var isPrimary = String(route) === "primary"
    var loaded = String((isPrimary ? p.lastLoadedPathPrimary
                                   : p.lastLoadedPathSecondary) || "")
    var saved = String((isPrimary ? p.lastSavedPathPrimary
                                  : p.lastSavedPathSecondary) || "")
    var autoOpen = String((isPrimary ? p.autoOpenOnLaunchPathPrimary
                                     : p.autoOpenOnLaunchPathSecondary) || "")
    var ownFolder = String(userPresetsDir || "")
    if (ownFolder !== "") {
        if (isPathUnderDir(saved, ownFolder)) return saved
        if (isPathUnderDir(loaded, ownFolder)) return loaded
        if (isPathUnderDir(autoOpen, ownFolder)) return autoOpen
    }
    return autoOpen || loaded || saved
}

// ---- the user's settings file, changed by another client ----

// The preferences the user's settings file carries for both clients.
var USER_SETTINGS_PREF_KEYS = [
    "userPresetsDir", "selectedPresetSet", "mergeConflictPolicy",
    "lastSavedPathPrimary", "lastSavedPathSecondary",
    "lastLoadedPathPrimary", "lastLoadedPathSecondary",
    "serviceIntentJson", "acceptedEulaVersion", "ruleSetOfferAnswered", "importOnlyActive", "autoLoadRulesOnLaunch",
    "routePrimaryLabel", "routeSecondaryLabel", "showNotifications", "notifySuggestionChanges",
    "notifyBlockNotices", "notifyRuleDuplicates", "hideBlockNoticeAddresses"
]

var DESKTOP_NOTICE_PREF_KEYS = ["showNotifications", "notifySuggestionChanges", "notifyBlockNotices", "notifyRuleDuplicates", "hideBlockNoticeAddresses"]

// An unchanged stamp after a read error is not a successful read. Keep
// addresses hidden until a later complete answer proves the file readable.
function privacyUnreadableAfter(previous, answer) {
    if (answer && answer.unreadable === true) return true
    if (answer && answer.changed === true) return false
    return previous === true
}

// Once a shared preference has been observed, an older GUI presence snapshot
// must not revert it while the window is catching up.
function sharedDesktopNotices(current, incoming, owned) {
    var values = Object.assign({}, current || {})
    var seen = Object.assign({}, owned || {})
    var src = incoming || {}
    for (var i = 0; i < DESKTOP_NOTICE_PREF_KEYS.length; i++) {
        var key = DESKTOP_NOTICE_PREF_KEYS[i]
        if (Object.prototype.hasOwnProperty.call(src, key) && typeof src[key] === "boolean") {
            values[key] = src[key]
            seen[key] = true
        }
    }
    return { values: values, owned: seen }
}

function windowDesktopNotices(current, owned, incoming) {
    var values = Object.assign({}, current || {})
    var seen = owned || {}
    var src = incoming || {}
    for (var i = 0; i < DESKTOP_NOTICE_PREF_KEYS.length; i++) {
        var key = DESKTOP_NOTICE_PREF_KEYS[i]
        if (!seen[key] && typeof src[key] === "boolean") values[key] = src[key]
    }
    return values
}

// A follow answer carries only changed fields. Preserve the other name and
// keep an empty name empty so the tray resolves its own language's default.
function sharedRouteLabels(primary, secondary, incoming) {
    var values = incoming || {}
    return {
        primary: Object.prototype.hasOwnProperty.call(values, "routePrimaryLabel")
            ? String(values.routePrimaryLabel) : String(primary || ""),
        secondary: Object.prototype.hasOwnProperty.call(values, "routeSecondaryLabel")
            ? String(values.routeSecondaryLabel) : String(secondary || "")
    }
}

// The id of the "settings file damaged" card after one follow answer;
// `current` is the one on screen ("" for none). A new episode gets a new id,
// so a card dismissed earlier does not silence it; an answer that did not
// read the file keeps the card, one that read it withdraws it.
function userSettingsDamageNoticeId(answer, current, nowMs) {
    var shown = String(current || "")
    if (!answer) return shown
    if (answer.damaged === true)
        return shown !== "" ? shown : "user-settings-damaged:" + String(nowMs)
    if (answer.changed === true) return ""
    return shown
}

// What the window takes of `incoming`, the shared fields another client
// changed: `take` goes into the preferences, `rebase` into the Apply/Cancel
// snapshot (`snapshot`, null when nothing waits). A buffered key the user
// changed and has not applied keeps the user's value; Cancel then returns to
// the incoming one.
function userSettingsAdoption(prefs, snapshot, buffered, incoming) {
    var p = prefs || {}
    var b = buffered || {}
    var src = incoming || {}
    var take = {}
    var rebase = {}
    var changed = false
    for (var i = 0; i < USER_SETTINGS_PREF_KEYS.length; i += 1) {
        var key = USER_SETTINGS_PREF_KEYS[i]
        if (!Object.prototype.hasOwnProperty.call(src, key)) continue
        var value = src[key]
        if (snapshot) {
            rebase[key] = value
            if (b[key] === true && snapshot[key] !== p[key]) continue
        }
        if (p[key] !== value) {
            take[key] = value
            changed = true
        }
    }
    return { take: take, rebase: rebase, changed: changed }
}

function samePathText(a, b) {
    var x = String(a || "")
    var y = String(b || "")
    if (x === "" || y === "") return x === y
    return isPathUnderDir(x, y) && isPathUnderDir(y, x)
}

// The rules files the tray works with. The window's own answer while it runs.
// Once it is gone, a route another client bound elsewhere since (`bound`, the
// shared file's binding, differs from the one that answer stood on) follows
// the shared file: writing the old file would put the new rules over another
// set. `bound` null, or a window that did not publish its binding: the
// answer stands.
function trayRulesPaths(snap, bound) {
    var s = snap || {}
    var out = {
        primary: String(s.rulesPathPrimary || ""),
        secondary: String(s.rulesPathSecondary || "")
    }
    if (s.windowRunning === true || !bound || typeof bound !== "object") return out
    var routes = [["primary", "boundPrimary"], ["secondary", "boundSecondary"]]
    for (var i = 0; i < routes.length; i += 1) {
        var stood = s[routes[i][1]]
        if (stood === null || stood === undefined) continue
        var now = String(bound[routes[i][0]] || "")
        if (!samePathText(now, stood)) out[routes[i][0]] = now
    }
    return out
}

// ---- the user's rule-set folder ----

// A name a set folder can take: plain, never a path or drive syntax.
function isUsableSetName(name) {
    var n = String(name || "").trim()
    if (n === "" || n === ".") return false
    if (n.indexOf("/") >= 0 || n.indexOf("\\") >= 0) return false
    if (n.indexOf(":") >= 0 || n.indexOf("..") >= 0) return false
    return true
}

// The folder of a rules file, with "/" separators; "" when the path names none.
function rulesFileFolder(path) {
    var norm = String(path || "").replace(/\\/g, "/")
    var slash = norm.lastIndexOf("/")
    return slash > 0 ? norm.substring(0, slash) : ""
}

// The name the set on screen is saved under when it moves into the user's
// folder: the folder of the files its rules came from, else the label of the
// set picked from the list, else `fallback` (the localized "My rules").
function adoptedSetName(prefs, fallback) {
    var p = prefs || {}
    var path = String(p.lastSavedPathPrimary || p.lastLoadedPathPrimary
        || p.lastSavedPathSecondary || p.lastLoadedPathSecondary || "")
    var candidate = ""
    if (path !== "") {
        var folder = rulesFileFolder(path)
        candidate = folder.substring(folder.lastIndexOf("/") + 1)
    }
    if (!isUsableSetName(candidate)) {
        var picked = String(p.selectedPresetSet || "")
        candidate = picked.substring(picked.indexOf(":") + 1)
    }
    return isUsableSetName(candidate) ? candidate : String(fallback || "")
}

// Do the rules on screen already live in `folder`: is the remembered file of
// either route inside it?
function rulesLiveInFolder(prefs, folder) {
    var dir = String(folder || "").replace(/\\/g, "/").replace(/\/+$/, "")
    if (dir === "") return false
    var routes = ["primary", "secondary"]
    for (var r = 0; r < routes.length; r += 1) {
        var home = rememberedRulesPathFor(prefs, routes[r], dir)
        if (home !== "" && isPathUnderDir(home, dir)) return true
    }
    return false
}

// `base`, or the first of `base (2)` … `base (99)` for which `hasFiles(name)`
// is false. Past 99 the last name is returned taken; the caller must not
// write into it.
function numberedSetName(base, hasFiles) {
    var name = String(base || "")
    for (var n = 2; n < 100 && hasFiles(name); n += 1)
        name = String(base || "") + " (" + n + ")"
    return name
}

// Offer the rule set `state.setName` to a user who has no rules: the first run
// is behind them (`firstRunDone`, finished before this launch), no rules file
// of theirs is bound, nothing is on screen (`localRules`), the offer was never
// answered, rule editing is not locked (`editsLocked`), and the service either
// answered that it holds none (`service` "running", `serviceRules` 0; -1 until
// it answers) or is not running ("stopped"). Twin of `rule_set_offer_due`.
function ruleSetOfferDue(state) {
    var s = state || {}
    if (s.firstRunDone !== true || s.answered === true || s.userBound === true
            || s.editsLocked === true) return false
    if (String(s.setName || "").trim() === "" || Number(s.localRules) > 0) return false
    var held = Number(s.serviceRules)
    if (s.service === "running") return held === 0
    return s.service === "stopped" && !(held > 0)
}

// ---- file URLs ----

// Local path behind a `file:` URL from a Qt file/folder dialog.
//
// The naive form drops eight characters after `file:///`, which is right for
// `file:///C:/x` and wrong everywhere else: on Linux `file:///home/u/rules.txt`
// comes back as `home/u/rules.txt`, a RELATIVE path, and the read then fails
// while the dialog reports the file the user picked. The leading slash belongs
// to the path unless a drive letter follows it.
//
// Percent-escapes are decoded: a dialog hands back `%20` for a space, and every
// caller passes the result straight to a file API.
function localPathFromFileUrl(urlValue) {
    var raw = String(urlValue || "")
    var rest
    if (raw.indexOf("file:///") === 0) {
        rest = raw.substring(7)
    } else if (raw.indexOf("file://") === 0) {
        // No third slash: what follows is a host, and the path is a UNC share.
        rest = "//" + raw.substring(7)
    } else {
        rest = raw
    }
    // `/C:/…` — a Windows drive; the slash is URL syntax, not path.
    if (/^\/[A-Za-z]:/.test(rest)) rest = rest.substring(1)
    try {
        return decodeURIComponent(rest)
    } catch (e) {
        return rest
    }
}

// ---- correlation id ----

// `origin` names the call site. Two different flows can submit a byte-identical
// preview payload, and when both are in flight at once the service log cannot
// tell them apart — the correlation id is the only place the difference can
// live. Omitting it keeps the id every existing caller produced.
function newCorrelationId(origin) {
    var prefix = origin ? ("rules-update-" + origin) : "rules-update"
    return prefix + "-" + Date.now() + "-" + Math.floor(Math.random() * 1e6)
}

// ---- offline-intents pure math ----

function pendingOfflineCount(obj) {
    if (!obj) return 0
    var rp = obj["route-policy"] || {}
    var st = obj["stability"] || {}
    var bd = obj["binding"] || {}
    // The binding namespace holds one undelivered fact, not a key per field,
    // so it counts as one — but it MUST count, or the store that carries it is
    // written out as empty and the parked assignment is lost.
    return Object.keys(rp).length + Object.keys(st).length
        + (bd.pending === true ? 1 : 0)
}

// ---- service-stability config -- the ONE wire-field declaration ----
//
// `settings.service-stability.set` is a FULL-ROW request exactly like
// `route.policy.update` below: a field the payload leaves out falls back to the
// server's serde default. The same two failure modes therefore apply, and this
// group had neither guardrail — its keys were enumerated by hand in a `switch`,
// once per helper, with each default spelled out inline.
//
// A value here MUST equal the serde default of the same field in
// `nrr_shared::ipc_payloads::ServiceStabilityConfigDto`; the Rust side is
// normative, this table is the mirror, and `stability_wire_contract.rs` in
// `apps/desktop/gui/tests` pins the two together so a drift fails `cargo test`
// rather than a hardware run.

// Wire key -> value used when the config does not carry the key.
var STABILITY_FIELD_DEFAULTS = {
    "verbose-logging-mode": "off",
    "verbose-logging-until-ms": 0,
    "conn-trace-ndjson-mode": "off",
    "conn-trace-ndjson-until-ms": 0,
    "conn-trace-ndjson-forced": false,
    "conn-trace-ndjson-forced-by": "",
    "conn-trace-gui": true,
    "rule-scope-service-driven": true,
    "routing-stop-policy": "teardown",
    "cache-refresh-interval-secs": 300,
    "enforcement-mode": "resolver",
    "secondary-liveness-window-secs": 0,
    "fake-ip-enabled": false,
    "dns-via-secondary": false,
    "dns-fast-answers": true,
    "fake-ip-udp-relay": false,
    "fake-ip-instant-rst": true
}

// Row fields whose value is not a scalar, so they cannot live in the table
// above but are still part of the config the writer round-trips.
var STABILITY_STRUCTURED_KEYS = ["ipc-accept-policy"]

// The administrator's rules lock: a write carries it only from the live row.
var STABILITY_INTENT_EXCLUDED_KEYS = ["allow-user-rule-edits"]

// Service-side clamps for the numeric fields. `non-positive` is the value a
// zero-or-negative input resolves to (0 = "disabled" for the liveness window,
// the default cadence for the cache refresh).
var STABILITY_FIELD_CLAMPS = {
    "secondary-liveness-window-secs": { "min": 5, "max": 3600, "non-positive": 0 },
    "cache-refresh-interval-secs": { "min": 60, "max": 86400, "non-positive": 300 }
}

// Legal values of the slug fields; anything else resolves to the default.
var STABILITY_FIELD_CHOICES = {
    "verbose-logging-mode": ["off", "timed", "until-restart"],
    "conn-trace-ndjson-mode": ["off", "timed", "until-restart"],
    "enforcement-mode": ["resolver", "reactive"],
    "routing-stop-policy": ["teardown", "persist"]
}

// True when `key` is a field of the config row this build knows about.
function stabilityKeyIsKnown(key) {
    return STABILITY_FIELD_DEFAULTS[key] !== undefined
        || STABILITY_STRUCTURED_KEYS.indexOf(key) >= 0
}

// The requests a log-window control (verbose logging, the connection trace on
// disk) offers, in display order.
var LOG_WINDOW_CHANGES = ["off", "one-hour", "four-hours", "until-restart"]

// Stability keys a service without the whole row still applies, each with the
// capability that says so. Where `serviceStabilityConfig` holds, every key does.
var STABILITY_KEY_CAPABILITY = {
    "verbose-logging-change": "verboseLogging",
    "conn-trace-ndjson-change": "connTraceLog",
    "conn-trace-gui": "connTraceLog"
}

// Keys that drive a feature of their own: even a service that applies the
// whole row only stores them where the platform lacks that feature.
var STABILITY_KEY_REQUIRES = {
    "fake-ip-enabled": "fakeIp",
    "fake-ip-udp-relay": "fakeIp",
    "fake-ip-instant-rst": "fakeIp"
}

// `supports` is the platform profile's capability map; an absent map or flag
// reads as supported, as the window's `supports()` does.
function _profileSupports(supports, feature) {
    return !supports || supports[feature] !== false
}

function stabilityKeyApplies(key, supports) {
    var feature = STABILITY_KEY_REQUIRES[key]
    if (feature !== undefined && !_profileSupports(supports, feature)) return false
    if (_profileSupports(supports, "serviceStabilityConfig")) return true
    var capability = STABILITY_KEY_CAPABILITY[key]
    return capability !== undefined && _profileSupports(supports, capability)
}

// The part of a stability patch this platform's service applies. A key it
// would only store must not be sent as if it took effect.
function stabilityPatchForPlatform(partial, supports) {
    var out = {}
    for (var key in (partial || {})) {
        if (stabilityKeyApplies(key, supports)) out[key] = partial[key]
    }
    return out
}

// Whether this platform's service applies any stability key at all.
function stabilityAnyKeyApplies(supports) {
    if (_profileSupports(supports, "serviceStabilityConfig")) return true
    for (var key in STABILITY_KEY_CAPABILITY) {
        if (_profileSupports(supports, STABILITY_KEY_CAPABILITY[key])) return true
    }
    return false
}

// Whether a write of `partial` would leave the `live` row as it is: every key
// is a scalar field already holding the patched value. A Set that changes
// nothing still asks for an administrator. An empty patch and a one-shot
// request are never "nothing". Twin of `stability::patch_changes_nothing`.
function stabilityPatchChangesNothing(live, partial) {
    var keys = Object.keys(partial || {})
    if (keys.length === 0) return false
    for (var i = 0; i < keys.length; i += 1) {
        var key = keys[i]
        if (STABILITY_FIELD_DEFAULTS[key] === undefined) return false
        if (stabilityEffective(live, key) !== stabilityCoerce(key, partial[key])) return false
    }
    return true
}

// Rust's `char::is_whitespace` over one UTF-16 unit (every such character
// lies in the BMP): the trim the rules-file reader applies.
function _rustIsSpaceUnit(u) {
    return (u >= 0x09 && u <= 0x0D) || u === 0x20 || u === 0x85 || u === 0xA0 || u === 0x1680
        || (u >= 0x2000 && u <= 0x200A) || u === 0x2028 || u === 0x2029 || u === 0x202F
        || u === 0x205F || u === 0x3000
}

// `raw` as the rule it names: a program value in one outer pair of double
// quotes loses them, as a rules-file line does. Every other value and rule
// type comes back as given. Twin of `rule_form::form_rule_value`.
function formRuleValue(ruleType, raw) {
    var v = String(raw)
    if (String(ruleType) !== "application" || v.length < 2
            || v.charAt(0) !== "\"" || v.charAt(v.length - 1) !== "\"") return v
    var a = 1
    var b = v.length - 1
    while (a < b && _rustIsSpaceUnit(v.charCodeAt(a))) a += 1
    while (b > a && _rustIsSpaceUnit(v.charCodeAt(b - 1))) b -= 1
    return a === b ? v : v.substring(a, b)
}

// Twin of routing_settings::doh_lockdown_status; never guesses the service verdict.
function dohLockdownStatus(policy) {
    var p = policy || {}
    var effective = p["doh-lockdown-effective"]
    if (typeof effective !== "boolean") return "unconfirmed"
    if (routePolicyEffective(p, "doh-lockdown-auto") === true)
        return effective ? "auto-on" : "auto-off"
    if (routePolicyEffective(p, "doh-lockdown-enabled") !== true)
        return effective ? "unconfirmed" : "manual-disabled"
    var scope = routePolicyEffective(p, "doh-lockdown-scope")
    if (scope === "always") return effective ? "manual-always" : "unconfirmed"
    if (scope !== "leak-protection-only") return "unconfirmed"
    var level = routePolicyEffective(p, "leak-protection")
    if (level !== "off" && level !== "sites" && level !== "everything") return "unconfirmed"
    var protectionOn = level === "sites" || level === "everything"
    if (protectionOn !== effective) return "unconfirmed"
    return effective ? "manual-protected" : "manual-waiting"
}

// Twin of dns_compatibility::merge: absent history is not proof of recovery.
function mergeDnsCompatibility(previous, incoming) {
    var next = incoming || { status: "unchecked", issues: [], "recovery-pending": false }
    var old = previous || {}
    var instance = String(old["instance-id"] || "")
    var sameInstance = instance !== "" && instance === String(next["instance-id"] || "")
    var oldSequence = Number(old.sequence || 0)
    var nextSequence = Number(next.sequence || 0)
    if (sameInstance && nextSequence < oldSequence) return old
    if (next.status === "verified"
            && ((instance !== "" && !sameInstance
                    && ((old.issues || []).length > 0 || old.status === "limited" || old.status === "needs-recheck"))
                || (sameInstance && nextSequence === oldSequence && old.status !== "verified"))) return old
    next = JSON.parse(JSON.stringify(next))
    var freshIssues = next.issues || []
    var resolver = next.resolver || {}
    var checked = next["last-checked-ms"] !== null && next["last-checked-ms"] !== undefined
    var systemDnsConfirmed = resolver["system-path"] === "reachable" && resolver.listener === "ready"
        && resolver.redirect === "ready" && resolver.upstream === "ready"
    var cached = (old.issues || []).filter(function(issue) {
        var resolverIssue = issue.reason === "local-resolver-unavailable"
        if (sameInstance && !resolverIssue && issue["needs-recheck"] !== true && freshIssues.length > 0) return false
        var generic = issue.reason === "resolver-contact" || issue.reason === "our-dns-block" || issue.reason === "unknown"
        var superseded = freshIssues.some(function(fresh) {
            return fresh.program === issue.program && (fresh.reason === issue.reason
                || (fresh.reason === "strict-browser-dns" && generic))
        })
        var connectionConfirmed = next["verified-program"] === issue.program && generic
        var resolverConfirmed = resolverIssue && systemDnsConfirmed && checked
            && next["last-checked-ms"] >= issue["last-seen-ms"]
        var secondaryConfirmed = checked && next["secondary-readiness"] === "ready" && issue.reason === "secondary-unavailable"
        return !(superseded || connectionConfirmed || resolverConfirmed || secondaryConfirmed)
    }).map(function(issue) {
        var copy = JSON.parse(JSON.stringify(issue))
        copy["needs-recheck"] = true
        return copy
    })
    var incomplete = next["history-incomplete"] === true || old["history-incomplete"] === true
    var programs = Object.create(null)
    var identities = Object.create(null)
    var programCount = 0
    var kept = []
    freshIssues.concat(cached).forEach(function(issue) {
        var program = String(issue.program || "")
        var reason = String(issue.reason || "")
        var evidence = String(issue.evidence || "")
        var knownProgram = Object.prototype.hasOwnProperty.call(programs, program)
        if (!program || utf8Over(program, 4096) || utf8Over(reason, 64) || utf8Over(evidence, 32)
                || kept.length >= 384 || (!knownProgram && programCount >= 64)) {
            incomplete = true
            return
        }
        var identity = JSON.stringify([program, reason])
        if (Object.prototype.hasOwnProperty.call(identities, identity)) return
        identities[identity] = true
        if (!knownProgram) { programs[program] = true; programCount += 1 }
        kept.push(issue)
    })
    next.issues = kept
    next["history-incomplete"] = incomplete
    if (cached.length > 0 || incomplete) next.status = "needs-recheck"
    if (!next["instance-id"] && next.status !== "verified" && instance !== "") {
        next = JSON.parse(JSON.stringify(next))
        next["instance-id"] = instance
        next.sequence = oldSequence
    }
    return next
}

// Rows follow the effective policy. Twin of routing_settings::offered.
function offeredRoutingSettings(supports, enforcementMode, leakProtection, secondaryBound, fakeIpEnabled) {
    var guards = _profileSupports(supports, "killSwitch")
    var stability = _profileSupports(supports, "serviceStabilityConfig")
    var fakeIp = _profileSupports(supports, "fakeIp")
    var level = String(leakProtection)
    var everything = level === "everything"
    var leakOn = everything || level === "sites"
    var resolver = String(enforcementMode) === "resolver"
    var bound = secondaryBound === true
    var fakeIpOn = fakeIpEnabled === true
    var rows = [
        ["kill-switch-protocols", guards && leakOn],
        ["allow-dns-over-primary", guards && everything],
        ["enforcement-mode", stability],
        ["dns-via-secondary", stability && bound],
        ["dns-fast-answers", stability && resolver],
        ["fake-ip-enabled", stability && resolver && fakeIp],
        ["fake-ip-unavailable", stability && resolver && !fakeIp],
        ["fake-ip-udp-relay", stability && resolver && fakeIp && fakeIpOn],
        ["fake-ip-instant-rst", stability && resolver && fakeIp && fakeIpOn],
        ["shared-ip-policy", true],
        ["kill-switch-strict-shared-ips", guards && leakOn],
        ["secondary-liveness-window-secs", stability && bound],
        ["service-stability-unavailable", !stability],
        ["local-networks", _profileSupports(supports, "localNetworkExceptions")]
    ]
    return rows.filter(function (row) { return row[1] }).map(function (row) { return row[0] })
}

// Whole hours and minutes left until `untilMs`, rounded up to the minute so
// the last minute never reads as zero.
function remainingHoursMinutes(untilMs, nowMs) {
    var left = Math.max(0, Number(untilMs || 0) - Number(nowMs || 0))
    var minutes = Math.ceil(left / 60000)
    return { "hours": Math.floor(minutes / 60), "minutes": minutes % 60 }
}

// Normalise ONE scalar stability value to the shape the wire expects, using the
// declared default to pick the coercion. Absent / null / empty reads as the
// default, so a live config, a parked offline intent and a QML literal all stay
// comparable with `===`.
function stabilityCoerce(key, raw) {
    var def = STABILITY_FIELD_DEFAULTS[key]
    if (def === undefined) return raw
    if (raw === undefined || raw === null || raw === "") return def
    if (typeof def === "boolean") return raw === true
    if (typeof def === "number") {
        var clamp = STABILITY_FIELD_CLAMPS[key]
        var n = raw | 0
        if (!clamp) return n
        if (n <= 0) return clamp["non-positive"]
        return Math.max(clamp["min"], Math.min(clamp["max"], n))
    }
    var s = String(raw)
    var choices = STABILITY_FIELD_CHOICES[key]
    if (choices && choices.indexOf(s) < 0) return def
    return s
}

// Effective CURRENT value of one service-stability key from a config DTO (or
// from any map with the same wire keys -- a parked-intent bucket, the display
// mirror). `undefined` for a key this build does not know.
function stabilityEffective(cfg, key) {
    cfg = cfg || {}
    if (key === "ipc-accept-policy") {
        var pol = cfg["ipc-accept-policy"] || cfg.ipc_accept_policy || {}
        if (String(pol["kind"] || pol.kind || "recoverable") === "critical")
            return { "kind": "critical" }
        return {
            "kind": "recoverable",
            "max-restarts": Number(pol["max-restarts"] || pol.max_restarts || 20),
            "backoff-base-ms": Number(pol["backoff-base-ms"] || pol.backoff_base_ms || 100),
            "backoff-cap-ms": Number(pol["backoff-cap-ms"] || pol.backoff_cap_ms || 5000)
        }
    }
    if (STABILITY_FIELD_DEFAULTS[key] === undefined) return undefined
    return stabilityCoerce(key, cfg[key])
}

// Build the FULL `settings.service-stability.set` payload for one write.
//
// Three passes, and the order is the whole point:
//   1. echo everything the service just reported, so a contract field this
//      build has never heard of rides back unchanged instead of being reset to
//      a serde default;
//   2. overlay what the USER decided (`intent`) for every key this write is not
//      touching. Without this pass a full-row write re-affirms whatever the
//      service currently holds -- and when the service holds its own default
//      because a delivery failed or its state DB was wiped, that silently
//      cancels the user's setting. Observed: a DNS-through-the-tunnel toggle
//      the user had switched on was written back as `false` by an unrelated
//      write, because the intent replay that should have delivered it had timed
//      out and the merge base was the service's fresh-boot default;
//   3. the keys THIS write is changing always win.
//
// `parked` is the offline-pending bucket. Those keys are deliberately NOT
// carried forward here: the pending-changes flow owns their delivery and
// pushes them as its own `partial`, so pushing them from an unrelated write
// would apply a change the user has not confirmed yet.
function mergeStabilityWrite(live, intent, parked, partial) {
    var out = {}
    var key
    for (key in (live || {})) out[key] = live[key]
    for (key in (intent || {})) {
        if (STABILITY_INTENT_EXCLUDED_KEYS.indexOf(key) >= 0) continue
        if (!stabilityKeyIsKnown(key)) continue
        if (parked && parked.hasOwnProperty(key)) continue
        out[key] = intent[key]
    }
    for (key in (partial || {})) out[key] = partial[key]
    return out
}

// Presentation facts only. A time gate is not an estimate of worker capacity.
// Twin: nrr_client_logic::discovery_probe::discovery_probe_queue.
function discoveryProbeQueue(queue) {
    if (!queue || ["rate", "workers", "cooldown", "ahead", "scheduled", "resources", "rules"].indexOf(queue["wait-kind"]) < 0)
        return null
    var ahead = queue["queued-ahead"]
    if (typeof ahead !== "number" || !isFinite(ahead) || Math.floor(ahead) !== ahead || ahead < 0 || ahead > 4294967295)
        return null
    var kind = queue["wait-kind"]
    var ms = queue["eligible-in-ms"]
    var seconds = null
    if ((kind === "rate" || kind === "cooldown") && typeof ms === "number"
            && isFinite(ms) && Math.floor(ms) === ms && ms >= 0 && ms <= 9007199254740991)
        seconds = Math.ceil(ms / 1000)
    var started = queue["last-probe-started-unix-ms"]
    if (typeof started !== "number" || !isFinite(started) || Math.floor(started) !== started || started <= 0 || started > 8640000000000000)
        started = null
    return {kind:kind, ahead:ahead, seconds:seconds, started:started}
}

// Only explicitly measured outcomes in the bounded discovery history. A
// missing result means the history does not retain one, never "not checked".
// Twin: nrr_client_logic::discovery_probe::discovery_previous_probe.
function discoveryPreviousProbe(history) {
    if (!Array.isArray(history)) return null
    for (var i = history.length - 1; i >= Math.max(0, history.length - 8); --i) {
        var step = history[i] || {}
        if (step.stage !== "probe" || ["primary-responds", "secondary-failed", "https-unconfirmed",
                "http-answered", "http-no-answer", "http-client-error", "http-server-error"].indexOf(step.reason) < 0)
            continue
        var at = step["at-unix-ms"]
        if (typeof at !== "number" || !isFinite(at) || Math.floor(at) !== at || at <= 0 || at > 8640000000000000)
            continue
        return {reason: step.reason, "at-unix-ms": at}
    }
    return null
}

// Wall-clock stamp for a table cell: "YYYY-MM-DD HH:MM", or an em dash when
// there is no usable time. Shared by the cache and connection-trace tables,
// which must not disagree about how a timestamp looks.
function formatTimestamp(ms) {
    var n = Number(ms || 0)
    if (!isFinite(n) || n <= 0) return "—"
    var d = new Date(n)
    function pad(x) { return (x < 10 ? "0" : "") + String(x) }
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate())
        + " " + pad(d.getHours()) + ":" + pad(d.getMinutes())
}

// ---- connection-trace remote-address classification ----

// True when a connection-trace remote endpoint is NOT an internet destination:
// loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16, fe80::/10) or a
// private LAN range (10/8, 172.16/12, 192.168/16, plus the IPv6 unique-local
// fc00::/7 counterpart).
//
// The input is the DISPLAY string of the trace row, so it may carry a port
// ("10.0.0.5:443", "[fe80::1%4]:53") and it may be masked by the Compact
// redaction tier. Anything that does not parse as one of the ranges above --
// including a masked or empty value -- returns false: the caller hides
// non-internet rows, and hiding a row we could not read would silently drop
// evidence from the view.
// True when a connection-trace endpoint is IPv6. The display string is either
// a bracketed literal ("[fe80::1]:53") or a bare address; a bare IPv6 has more
// than one colon, while "1.2.3.4:443" has exactly one. A masked or empty value
// reads as NOT v6 — the caller narrows the view with this, and a row we cannot
// read must not be presented as evidence about a family.
function isIpv6Endpoint(endpoint) {
    var s = String(endpoint || "").trim()
    if (s === "") return false
    if (s.charAt(0) === "[") return true
    return s.split(":").length > 2
}

function isNonInternetAddress(remote) {
    var host = String(remote || "").trim()
    if (host === "") return false
    if (host.charAt(0) === "[") {
        // Bracketed IPv6 literal: "[::1]:443" -> "::1".
        var close = host.indexOf("]")
        host = close > 0 ? host.substring(1, close) : host.substring(1)
    } else {
        // Bare IPv6 has several colons; only strip a single trailing ":port".
        var lastColon = host.lastIndexOf(":")
        if (lastColon > 0 && host.indexOf(":") === lastColon)
            host = host.substring(0, lastColon)
    }
    // Drop an IPv6 zone index ("fe80::1%4").
    var zone = host.indexOf("%")
    if (zone >= 0) host = host.substring(0, zone)
    host = host.toLowerCase()
    if (host === "") return false

    if (host.indexOf(":") !== -1) {
        if (host === "::1") return true
        if (/^fe[89ab]/.test(host)) return true   // link-local fe80::/10
        if (/^f[cd]/.test(host)) return true      // unique-local fc00::/7
        return false
    }

    var parts = host.split(".")
    if (parts.length !== 4) return false
    var octets = []
    for (var i = 0; i < 4; i += 1) {
        if (!/^\d{1,3}$/.test(parts[i])) return false
        var n = parseInt(parts[i], 10)
        if (n > 255) return false
        octets.push(n)
    }
    if (octets[0] === 127) return true                                  // 127.0.0.0/8
    if (octets[0] === 169 && octets[1] === 254) return true             // 169.254.0.0/16
    if (octets[0] === 10) return true                                   // 10.0.0.0/8
    if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true // 172.16.0.0/12
    if (octets[0] === 192 && octets[1] === 168) return true             // 192.168.0.0/16
    return false
}

// ---- connection trace grouping ----
//
// Twin of `nrr_client_logic::conn_trace::group_trace_rows`;
// `core/client-logic/tests/vectors/conn_trace_groups.json` holds the two
// together. Paths are what the OS reports for other users' processes too: the
// read is bounded, and a path that does not read joins the rows without one.

// `nrr_shared::app_path::MAX_PATH_BYTES` and `MAX_PATH_SEGMENTS`.
var CONN_TRACE_PATH_MAX_BYTES = 32768
var CONN_TRACE_PATH_MAX_SEGMENTS = 256

// The grouping slugs in the order they are offered; "program" is the default.
var CONN_TRACE_GROUPINGS = ["none", "program", "folder"]

function connTraceGroupingOrDefault(slug) {
    var s = String(slug || "")
    return CONN_TRACE_GROUPINGS.indexOf(s) >= 0 ? s : "program"
}

// ---- the cache list's filters (nrr-client-logic `cache_view`) ----

// The filter boxes' choices, in the order the window offers them; "all" is off.
var CACHE_SOURCE_FILTERS = ["all", "dns", "observed-from-traffic", "manual-refresh",
    "imported-seed", "cache-rebuild", "os-cache-seed", "reverse-confirmed", "browser-history-seed"]
var CACHE_FRESHNESS_FILTERS = ["all", "fresh", "stale"]
var CACHE_ROUTE_FILTERS = ["all", "primary", "secondary", "none"]

// Whether a cache row (wire fields `source`, `freshness`, `expected_route`)
// passes the three filters; an empty slug reads as "all". Backend slugs are
// snake_case and the filter slugs kebab-case, so the row's are folded.
function cacheEntryPassesFilters(entry, sourceSlug, freshnessBucket, routeSlug) {
    var e = entry || {}
    var src = String(sourceSlug || "all")
    if (src !== "all" && String(e.source || "").replace(/_/g, "-") !== src) return false
    var fresh = String(freshnessBucket || "all")
    // "fresh" = the `fresh` slug only; "stale" = every other slug.
    var isFresh = String(e.freshness || "").replace(/_/g, "-") === "fresh"
    if (fresh === "fresh" && !isFresh) return false
    if (fresh === "stale" && isFresh) return false
    var route = String(routeSlug || "all")
    if (route === "all") return true
    var r = String(e.expected_route || "")
    // No rule can cover an IPv6 row: it sits with the rows no rule names.
    if (route === "none") return r === "" || r === "ipv6"
    return r === route
}

// Whether `s` holds more than `limit` bytes as UTF-8.
function utf8Over(s, limit) {
    var n = 0
    for (var i = 0; i < s.length; i += 1) {
        var u = s.charCodeAt(i)
        if (u < 0x80) n += 1
        else if (u < 0x800) n += 2
        else if (u >= 0xD800 && u <= 0xDBFF && i + 1 < s.length
                 && s.charCodeAt(i + 1) >= 0xDC00 && s.charCodeAt(i + 1) <= 0xDFFF) {
            n += 4
            i += 1
        } else n += 3
        if (n > limit) return true
    }
    return false
}

function _ctHasControl(s) {
    for (var i = 0; i < s.length; i += 1) {
        var u = s.charCodeAt(i)
        if (u <= 0x1F || (u >= 0x7F && u <= 0x9F)) return true
    }
    return false
}

// { root, folders, file } as spelled, or null when the path names no file.
function _ctProgramPath(raw, windows) {
    var path = String(raw === undefined || raw === null ? "" : raw)
    if (utf8Over(path, CONN_TRACE_PATH_MAX_BYTES) || _ctHasControl(path)) return null
    path = path.trim()
    var root = ""
    var rest
    if (windows) {
        var u = path.replace(/\//g, "\\")
        if (/^\\\\\?\\unc\\/i.test(u)) u = "\\\\" + u.substring(8)
        else if (u.indexOf("\\\\?\\") === 0 || u.indexOf("\\\\.\\") === 0) u = u.substring(4)
        if (u.indexOf("\\\\") === 0) {
            var parts = u.substring(2).split("\\").filter(function (p) { return p !== "" })
            if (parts.length < 2) return null
            if (parts[0] === "." || parts[0] === ".." || parts[1] === "." || parts[1] === "..") {
                return null
            }
            root = "\\\\" + parts[0] + "\\" + parts[1]
            rest = parts.slice(2).join("\\")
        } else {
            if (!/^[A-Za-z]:(\\|$)/.test(u)) return null
            root = u.charAt(0) + ":"
            rest = u.substring(2)
        }
    } else {
        if (path.charAt(0) !== "/") return null
        rest = path.substring(1)
    }
    var segments = []
    var raws = rest.split(windows ? "\\" : "/")
    for (var i = 0; i < raws.length; i += 1) {
        var seg = raws[i]
        if (seg === "" || seg === ".") continue
        if (seg === "..") return null
        if (windows) {
            // A colon past the drive is a stream name; Windows drops trailing
            // dots and spaces.
            if (seg.indexOf(":") >= 0) return null
            seg = seg.replace(/[. ]+$/, "")
            if (seg === "") return null
        }
        segments.push(seg)
        if (segments.length > CONN_TRACE_PATH_MAX_SEGMENTS) return null
    }
    if (segments.length === 0) return null
    var file = segments.pop()
    return { "root": root, "folders": segments, "file": file }
}

function _ctFolderText(root, folders, sep) {
    if (folders.length === 0)
        return (root === "" || root.charAt(root.length - 1) === ":") ? root + sep : root
    return root + sep + folders.join(sep)
}

function _ctCompareSegments(a, b) {
    var n = Math.min(a.length, b.length)
    for (var i = 0; i < n; i += 1) {
        if (a[i] < b[i]) return -1
        if (a[i] > b[i]) return 1
    }
    return a.length - b.length
}

function _ctStartsWith(folder, top) {
    if (top.length > folder.length) return false
    for (var i = 0; i < top.length; i += 1) {
        if (folder[i] !== top[i]) return false
    }
    return true
}

// The trace rows (`process`, `process_path`) grouped as `grouping` asks, on a
// trace observed on `os` (`PlatformProfile.os`), which decides the separator
// and whether case matters. Each group: kind ("program" | "folder" |
// "no-path"), key, label, ruleValue (null unless a folder below a root), rows
// (indices into `rows`), programs, header. "none" gives no groups.
function connTraceGroups(rows, grouping, os) {
    var g = String(grouping || "")
    if (g !== "program" && g !== "folder") return []
    var list = rows || []
    var o = String(os || "")
    var windows = o !== "linux" && o !== "macos"
    var foldCase = o !== "linux"
    var sep = windows ? "\\" : "/"
    var rootLen = windows ? 1 : 0
    var fold = function (s) { return foldCase ? s.toLowerCase() : s }
    var paths = []
    for (var i = 0; i < list.length; i += 1) {
        var r = list[i] || {}
        paths.push(_ctProgramPath(r.process_path, windows))
    }
    var processOf = function (k) {
        var r = list[k] || {}
        return String(r.process || "")
    }
    var identity = function (k) {
        var p = paths[k]
        if (p === null) return "n" + processOf(k)
        return fold("p" + _ctFolderText(p.root, p.folders, sep) + sep + p.file)
    }
    var programs = function (members) {
        var seen = {}
        var n = 0
        for (var m = 0; m < members.length; m += 1) {
            var id = "k" + identity(members[m])
            if (seen[id] !== true) { seen[id] = true; n += 1 }
        }
        return n
    }
    var byLabel = function (a, b) {
        var la = a.label.toLowerCase(), lb = b.label.toLowerCase()
        return la < lb ? -1 : (la > lb ? 1 : 0)
    }
    var groups = []
    var at = {}
    if (g === "program") {
        for (var p = 0; p < list.length; p += 1) {
            var name = processOf(p) || "—"
            var slot = at["k" + name]
            if (slot === undefined) {
                slot = groups.length
                at["k" + name] = slot
                groups.push({ "kind": "program", "key": "program:" + name, "label": name,
                              "ruleValue": null, "rows": [], "programs": 0, "header": false })
            }
            groups[slot].rows.push(p)
        }
        for (var q = 0; q < groups.length; q += 1) {
            groups[q].programs = programs(groups[q].rows)
            groups[q].header = groups[q].rows.length > 1
        }
        groups.sort(byLabel)
        return groups
    }

    var keyOf = function (path) {
        var key = path.root === "" ? [] : [fold(path.root)]
        for (var f = 0; f < path.folders.length; f += 1) key.push(fold(path.folders[f]))
        return key
    }
    // Distinct folders, each with the row that first spelled it.
    var firstRow = {}
    var folders = []
    var keys = []
    for (var a = 0; a < paths.length; a += 1) {
        if (paths[a] === null) { keys.push(null); continue }
        var key = keyOf(paths[a])
        keys.push(key)
        var id = "k" + key.join("\n")
        if (firstRow[id] === undefined) {
            firstRow[id] = a
            folders.push(key)
        }
    }
    // Sorted by segments, a folder's descendants follow it in one run; a root
    // never takes in the folders below it.
    folders.sort(_ctCompareSegments)
    var groupOf = {}
    var current = null
    for (var b = 0; b < folders.length; b += 1) {
        var folder = folders[b]
        var top = (current !== null && _ctStartsWith(folder, current)) ? current : folder
        current = folder.length > rootLen ? top : null
        groupOf["k" + folder.join("\n")] = top
    }
    var withoutPath = []
    for (var c = 0; c < paths.length; c += 1) {
        if (keys[c] === null) { withoutPath.push(c); continue }
        var t = groupOf["k" + keys[c].join("\n")]
        var tid = "k" + t.join("\n")
        var at2 = at[tid]
        if (at2 === undefined) {
            at2 = groups.length
            at[tid] = at2
            var first = paths[firstRow[tid]]
            var below = t.length - rootLen
            var label = _ctFolderText(first.root, first.folders.slice(0, below), sep)
            groups.push({ "kind": "folder", "key": "folder:" + fold(label), "label": label,
                          "ruleValue": below > 0 ? label + sep + "*" : null,
                          "rows": [], "programs": 0, "header": true })
        }
        groups[at2].rows.push(c)
    }
    for (var d = 0; d < groups.length; d += 1)
        groups[d].programs = programs(groups[d].rows)
    groups.sort(byLabel)
    if (withoutPath.length > 0) {
        groups.push({ "kind": "no-path", "key": "no-path", "label": "", "ruleValue": null,
                      "rows": withoutPath, "programs": programs(withoutPath), "header": true })
    }
    return groups
}

// How soon a success over the additional route must follow a held connection
// for the two to read as one row (`LEARNED_ROUTE_WINDOW_MS`).
var CONN_TRACE_LEARNED_ROUTE_WINDOW_MS = 10000

function _ctEndpointAddress(remote) {
    var s = String(remote || "").trim()
    if (s.charAt(0) === "[") {
        var close = s.indexOf("]")
        return close === -1 ? s.slice(1) : s.slice(1, close)
    }
    var first = s.indexOf(":"), last = s.lastIndexOf(":")
    return (first !== -1 && first === last) ? s.slice(0, last) : s
}

function _ctOutcomeKey(r) {
    var address = _ctEndpointAddress(r.remote)
    var path = String(r.process_path || ""), name = String(r.process || "")
    var program
    if (path !== "") program = "p" + path
    else if (name !== "" && name !== "?") program = "n" + name
    else return null
    return address === "" ? null : program + "\n" + address
}

// Each held connection (our block, not a rule's) followed within the window by
// the same program reaching the same address over the additional route,
// paired with the earliest such success: [{ held, routed }] by `held`. The
// list then shows the success alone, saying it was held first.
function connTraceLearnedRoutes(rows) {
    var list = rows || []
    var routed = {}
    for (var i = 0; i < list.length; i += 1) {
        var r = list[i] || {}
        var t = Number(r.observed_at_ms)
        if (r.verdict !== "permit" || r.egress_role !== "secondary" || !(t > 0)) continue
        var key = _ctOutcomeKey(r)
        if (key === null) continue
        var slot = routed["k" + key]
        if (slot === undefined) { slot = []; routed["k" + key] = slot }
        slot.push({ "t": t, "i": i })
    }
    for (var k in routed) {
        routed[k].sort(function (a, b) { return a.t !== b.t ? a.t - b.t : a.i - b.i })
    }
    var out = []
    for (var h = 0; h < list.length; h += 1) {
        var held = list[h] || {}
        var at = Number(held.observed_at_ms)
        var reason = String(held.block_reason || "")
        if (held.verdict !== "block" || held.blocked_by !== "netrulerouter" || !(at > 0)) continue
        if (reason !== "route-unavailable" && reason !== "unattributed" && reason !== "") continue
        var heldKey = _ctOutcomeKey(held)
        var successes = heldKey === null ? undefined : routed["k" + heldKey]
        if (successes === undefined) continue
        for (var s = 0; s < successes.length; s += 1) {
            if (successes[s].t < at) continue
            if (successes[s].t - at <= CONN_TRACE_LEARNED_ROUTE_WINDOW_MS)
                out.push({ "held": h, "routed": successes[s].i })
            break
        }
    }
    return out
}

// ---- interface-role secondary-name matching ----

// Mirror of the service's `description_matches_display_name`: tokens split on
// whitespace, `_` and `-`, version tokens dropped, symmetric containment, and
// at least one shared token that names a vendor rather than a category. Any
// drift makes the GUI report "adapter not found" for a binding the service has
// already re-matched ("x_VPN" vs "x VPN OpenVPN Adapter").
var ADAPTER_GENERIC_NAME_TOKENS = [
    "vpn", "adapter", "tunnel", "client", "network", "connection",
    "ethernet", "wireless", "virtual", "tap", "wintun",
    "local", "area", "wi", "fi", "bluetooth", "lan",
    "подключение", "подключения", "по", "локальной", "сети", "сеть",
    "сетевое", "сетевой", "беспроводная", "беспроводное", "адаптер",
    "туннель", "клиент", "виртуальный", "виртуальная"
]

function storedNameMatchesLive(storedName, liveText) {
    function _coreTokens(s) {
        var out = []
        var parts = String(s || "").toLowerCase().split(/[\s_-]+/)
        for (var i = 0; i < parts.length; i += 1) {
            var t = parts[i].replace(/^\*+|\*+$/g, "")
            if (t === "") continue
            var stripped = t.replace(/^v+/, "")
            if (stripped !== "" && /^[0-9.]+$/.test(stripped)) continue
            out.push(t)
        }
        return out
    }
    var saved = _coreTokens(storedName)
    var live = _coreTokens(liveText)
    if (saved.length === 0 || live.length === 0) return false
    function _subset(a, b) {
        for (var i = 0; i < a.length; i += 1)
            if (b.indexOf(a[i]) === -1) return false
        return true
    }
    if (!_subset(saved, live) && !_subset(live, saved)) return false
    for (var j = 0; j < saved.length; j += 1) {
        if (live.indexOf(saved[j]) !== -1
                && ADAPTER_GENERIC_NAME_TOKENS.indexOf(saved[j]) === -1)
            return true
    }
    return false
}

// ---- service interface wire-row -> model-row mapping ----

function mapWireInterfaceRow(w) {
    if (!w) return null
    var of = w["observed-facts"] || {}
    var da = w["derived-assessment"] || {}
    var rec = w["recommendation"] || {}
    return {
        persistentId: String(w["persistent-id"] || ""),
        name: String(w["name"] || ""),
        description: String(w["interface-description"] || ""),
        type: String(w["interface-type"] || ""),
        kind: String(w["kind"] || ""),
        deviceTechnology: String(w["device-technology"] || ""),
        ip: String(w["local-ip"] || "-"),
        gateway: String(w["gateway"] || "-"),
        dns: String(w["dns-servers"] || "-"),
        hasDefaultRoute: !!w["has-default-route"],
        // Three-valued on the wire: absent = the service did not evaluate it
        // (older build, or the route table could not be read). Keep the
        // distinction — `false` means "evaluated: nowhere to forward to".
        hasForwardingPath: (w["has-forwarding-path"] === undefined
            || w["has-forwarding-path"] === null)
            ? null : !!w["has-forwarding-path"],
        availability: String(w["availability"] || ""),
        selectedRole: "",
        routeState: String(w["route-state"] || "not-selected"),
        isBluetoothLike: !!w["is-bluetooth-like"],
        observedFacts: {
            connectivityState: String(of["connectivity-state"] || ""),
            externalIpStatus: String(of["external-ip-status"] || ""),
            externalIp: (of["external-ip"] === undefined ? null : of["external-ip"])
        },
        derivedAssessment: {
            vpnTunnelLikelihood: String(da["vpn-tunnel-likelihood"] || ""),
            virtualInterfaceLikelihood: String(da["virtual-interface-likelihood"] || ""),
            serviceInterfaceLikelihood: String(da["service-interface-likelihood"] || ""),
            classification: String(da["classification"] || ""),
            confidencePercent: Number(da["confidence-percent"] || 0),
            heuristicOnly: !!da["heuristic-only"],
            signals: da["signals"] || []
        },
        recommendation: {
            "class": String(rec["class"] || ""),
            confidence: String(rec["confidence"] || ""),
            advisoryOnly: !!rec["advisory-only"],
            keySignals: rec["key-signals"] || [],
            excludedAlternatives: rec["excluded-alternatives"] || []
        }
    }
}

// ---- external-IP "last known" cache ----

// Stable key for the external-IP sidecar cache: the persistent adapter id
// when the adapter has one, else a name-derived fallback. Mirrors the
// identity choice the launcher's DAO uses, so the same key is produced on
// both the write side (fresh service rows) and the read side (a delegate
// looking its adapter up in the cached map).
// Key under which the last address seen on a ROUTE is cached, beside the
// per-adapter entries. The tray reads it: it presents addresses by route and,
// with the service stopped, cannot ask which adapter holds which role.
function externalIpRoleCacheKey(role) {
    return "role:" + String(role === undefined || role === null ? "" : role).trim()
}

function externalIpCacheKey(persistentId, name) {
    var id = String(persistentId === undefined || persistentId === null ? "" : persistentId).trim()
    if (id !== "") return id
    return "name:" + String(name === undefined || name === null ? "" : name).trim()
}

// Local, short rendering of a cached timestamp: "HH:MM" when observed within
// the last 24h, "DD.MM HH:MM" once older -- so a muted "last known" hint
// never claims to be more current than it is.
function formatLastKnownTimestamp(observedAtMs, nowMs) {
    if (!observedAtMs) return ""
    var d = new Date(observedAtMs)
    if (isNaN(d.getTime())) return ""
    var now = (nowMs === undefined || nowMs === null) ? Date.now() : nowMs
    var hh = ("0" + d.getHours()).slice(-2)
    var mm = ("0" + d.getMinutes()).slice(-2)
    var timePart = hh + ":" + mm
    if ((now - observedAtMs) < 24 * 60 * 60 * 1000) return timePart
    var dd = ("0" + d.getDate()).slice(-2)
    var mo = ("0" + (d.getMonth() + 1)).slice(-2)
    return dd + "." + mo + " " + timePart
}

// An enforcement status that says the additional link is not up: whatever
// exit address was shown for it no longer describes anything.
var SECONDARY_LINK_ENDED_STATUSES = ["secondary-down", "adapter-gone", "adapter-failed"]

function secondaryLinkEnded(status, role) {
    return String(role || "") === "secondary"
        && SECONDARY_LINK_ENDED_STATUSES.indexOf(String(status || "")) >= 0
}

// ---- live adapter list ----

// The enumerations that are this machine's. Any other spelling, an unknown one
// included, is placeholder rows: a role bound to one names no adapter here.
var INTERFACES_LIVE_SOURCES = ["windows-live", "linux-live"]

function interfacesSourceIsLive(source) {
    return typeof source === "string" && INTERFACES_LIVE_SOURCES.indexOf(source) >= 0
}

function _asciiLower(s) {
    return s.replace(/[A-Z]/g, function(c) { return c.toLowerCase() })
}

// Index of the wire row a wire route binding names: its current id takes
// priority over earlier ids regardless of row order, ASCII case-insensitive.
// Returns -1 for none. How a client fills the `selected-role` the service
// leaves empty.
// Lists from the C++ bridge are Qt sequences, which `Array.isArray` rejects.
function _isList(value) {
    return !!value && typeof value === "object" && typeof value.length === "number"
}

function boundWireRowIndex(rows, binding) {
    if (!_isList(rows) || !binding || typeof binding !== "object") return -1
    var id = binding["stable-id"]
    var current = typeof id === "string" ? _asciiLower(id) : ""
    function matches(row, wanted) {
        if (wanted === "") return false
        row = row || {}
        return _asciiLower(String(row["persistent-id"] || "")) === wanted ||
               _asciiLower(String(row["adapter-name"] || "")) === wanted
    }
    for (var i = 0; i < rows.length; i += 1) {
        if (matches(rows[i], current)) return i
    }
    var ids = []
    var known = binding["known-stable-ids"]
    if (_isList(known)) {
        for (var k = 0; k < known.length; k += 1) {
            if (typeof known[k] === "string" && known[k] !== "") ids.push(_asciiLower(known[k]))
        }
    }
    for (var j = 0; j < rows.length; j += 1) {
        for (var n = 0; n < ids.length; n += 1) {
            if (matches(rows[j], ids[n])) return j
        }
    }
    return -1
}

// The main-connection binding a confirmed suggestion writes: the one row whose
// connection name or driver description is `name` (ASCII case aside). null
// when no row or more than one answers to it: the choice then goes to the
// interfaces window. Twin: nrr_client_logic::adapters::suggested_primary_binding.
function suggestedPrimaryBinding(rows, name) {
    var wanted = _asciiLower(String(name || "").trim())
    if (!_isList(rows) || wanted === "") return null
    var found = null
    for (var i = 0; i < rows.length; i += 1) {
        var row = rows[i] || {}
        var shown = _asciiLower(String(row["name"] || "").trim())
        var driver = _asciiLower(String(row["interface-description"] || "").trim())
        if (shown !== wanted && driver !== wanted) continue
        if (found !== null) return null
        found = row
    }
    if (found === null || String(found["persistent-id"] || "") === "") return null
    var display = String(found["name"] || "").trim()
    return {
        "stable-id": String(found["persistent-id"]),
        "display-name": display !== "" ? display : String(name).trim(),
        "user-confirmed": true
    }
}

// ---- own fake-IP TUN adapter detection ----

// True when a mapped interface row is NetRuleRouter's OWN fake-IP TUN adapter
// (Wintun on Windows), which is created with the product name as its interface
// name (`TunAdapterConfig::default()` in core/platform/api/src/fake_ip/tun.rs).
// It must never be offered for primary/secondary role assignment: binding a
// route to our own tunnel would loop traffic back into ourselves.
//
// Identity choice — of the fields a wire row carries, the OS friendly name is
// the least fragile: `persistentId` (GUID) changes every time the adapter is
// recreated, and the driver description ("Wintun Userspace Tunnel") is shared
// by every Wintun consumer (WireGuard and others), so matching on it would
// hide the user's real VPN adapters. Exact match on the name we create the
// adapter with is the same identity the OS shows in `ipconfig`.
//
// Deliberately a GUI-side display filter, not a snapshot-provider (Rust-side)
// filter: the service keeps enumerating the adapter, so every diagnostics /
// statistics surface still sees it — only the role-assignment model drops it.
// The trade-off is that each future role-assignment surface must apply this
// helper itself; a provider-side filter would be automatic but would blind
// the diagnostic surfaces too.
function isOwnFakeIpTunRow(row) {
    return !!row && String(row.name || "") === "NetRuleRouter"
}

// ---- "can this adapter carry traffic out?" guardrail ----

// True when `gateway` names an address packets can actually be handed to.
// The enumeration writes the literal "-" for "no gateway" (never an empty
// string), and an all-zeroes gateway is the same thing spelled differently.
function _interfaceHasUsableGateway(gateway) {
    var g = String(gateway === undefined || gateway === null ? "" : gateway).trim()
    if (g === "" || g === "-") return false
    if (g === "0.0.0.0" || g === "::" || g === "::0") return false
    return true
}

// Why a mapped interface row cannot carry traffic out, or "" when it can.
// Operates on the row shape produced by `mapWireInterfaceRow`.
//
//   "virtual-host-only" -- confidently a virtual/host-only adapter (VirtualBox,
//                          VMware, Hyper-V internal, docker bridge) AND it has
//                          no gateway.
//
// An adapter that is merely DOWN is deliberately never flagged: a disconnected
// ethernet port or a VPN tunnel that is not up yet legitimately reports no
// gateway and no default route, and binding it ahead of time is a supported
// workflow (the role activates when the adapter comes back up).
//
//   "no-forwarding-path" -- the service found neither a gateway nor a
//                          default-style route with a real next-hop on this
//                          interface: there is nowhere for it to forward to.
//
// `hasDefaultRoute` must NEVER be used for this: the enumeration derives it as
// `gateway != "-"`, so it is the same fact spelled twice and reads false for
// every healthy gateway-less tunnel (OpenVPN/WireGuard install split-default
// routes instead of a gateway). `hasForwardingPath` is the real signal — the
// service computes it from the route table with the same function the routing
// layer uses to pick a next hop, so the GUI can never call an adapter unusable
// that the router would route through. It is absent (false) on a service that
// predates the field, which is why it only ever *adds* a reason: a missing
// signal must not manufacture a warning.
//
// Slug values come from the enumeration: `availability` is
// "available" | "unavailable" | "requires-check"; `classification` is
// "regular-interface" | "vpn-or-tunnel-likely" | "virtual-interface-likely" |
// "service-interface-likely"; every likelihood is "likely" | "possible" |
// "unlikely" | "unknown", with 70 the confidence a two-point heuristic hit
// scores (a single weak signal only reaches 50).
function unroutableInterfaceReasonSlug(row) {
    if (!row) return ""
    if (String(row.availability || "") !== "available") return ""
    if (_interfaceHasUsableGateway(row.gateway)) return ""
    var assessment = row.derivedAssessment || {}
    var virtualLikelihood = String(assessment.virtualInterfaceLikelihood || "")
    var classification = String(assessment.classification || "")
    var confidence = Number(assessment.confidencePercent || 0)
    var confidentlyVirtual = virtualLikelihood === "likely"
        || (classification === "virtual-interface-likely" && confidence >= 70)
    if (confidentlyVirtual) return "virtual-host-only"
    // Evaluated by the service and negative: no gateway and no default-style
    // route with a real next-hop. `null` (not evaluated) never warns.
    if (row.hasForwardingPath === false) return "no-forwarding-path"
    return ""
}

// How one adapter reads to a user, everywhere it is named.
//
// The CONNECTION name leads and the driver description follows. Which way round
// they go is the whole point: the description names the driver ("WireGuard
// Tunnel", "TAP-Windows Adapter V9") and is shared by every tunnel of that kind,
// while the connection name is what the user themselves gave it or what their
// VPN client wrote there. A dialog that said only the description asked people
// to recognise their VPN by the driver behind it.
//
// The description is still worth showing — a laptop with "Wi-Fi", "Wi-Fi 2" and
// "Ethernet 3" needs it to tell them apart — so it is appended, not dropped, and
// only when it adds something the name does not already say.
function adapterDisplayName(row) {
    if (!row) return ""
    var name = String(row.name || "").trim()
    var descr = String(row.description || "").trim()
    if (name === "") return displayText(descr)
    if (descr === "" || descr === name) return displayText(name)
    return displayText(name + " \u2014 " + descr)
}

// The hint beside an adapter's kind: "no-internet" for a link with no way out,
// else the service's own role recommendation — "looks-primary", "looks-vpn" or
// "". A tunnel's kind already says VPN, so it gets no second word for it.
function adapterRoleHintSlug(row) {
    if (!row) return ""
    var kind = String(row.kind || "")
    // A tunnel has no route out until its client installs one; that is not a
    // fault worth a word beside its name.
    if (kind !== "tunnel" && interfaceCannotCarryTrafficOut(row)) return "no-internet"
    var cls = String((row.recommendation || {})["class"] || "")
    if (cls === "preferred-primary") return "looks-primary"
    if (kind === "tunnel" || kind === "virtual") return ""
    var vpn = String((row.derivedAssessment || {}).vpnTunnelLikelihood || "")
    if (vpn === "likely" || (vpn === "possible" && cls === "preferred-secondary"))
        return "looks-vpn"
    return ""
}

// `nrr_client_logic::adapters::looks_like_tunnel`: a kind the OS decided
// outranks the name (a bridged tap is a VM's port); "other" decides nothing.
function adapterLooksLikeTunnel(row) {
    if (!row) return false
    var kind = String(row.kind || "")
    var byKind = kind !== "" && kind !== "other"
        ? kind === "tunnel"
        : String((row.derivedAssessment || {}).classification || "").toLowerCase().indexOf("vpn") >= 0
    return byKind || adapterRoleHintSlug(row) === "looks-vpn"
}

// `nrr_client_logic::adapters::first_run_suggestion`: the index of the one
// connected adapter that looks like the main link (or a tunnel, for
// "secondary"), -1 when none or several do. `skipIndex` is the row the other
// route is picked for (-1 for none): one adapter never carries both.
function firstRunSuggestion(rows, role, skipIndex) {
    var skip = typeof skipIndex === "number" ? skipIndex : -1
    var found = -1
    for (var i = 0; i < (rows || []).length; i += 1) {
        var row = rows[i]
        if (i === skip) continue
        if (!row || String(row.availability || "") !== "available") continue
        if (isOwnFakeIpTunRow(row) || adapterHeldOtherRole(row, role) !== "") continue
        var fits = role === "primary"
            ? adapterRoleHintSlug(row) === "looks-primary"
            : adapterLooksLikeTunnel(row)
        if (!fits) continue
        if (found >= 0) return -1
        found = i
    }
    return found
}

// While the first-run window asks for the additional connection: the row of
// `now` that came up since `before`, named as the VPN the user just started;
// -1 for none. Holding no role, not our own tunnel, not `skipIndex` (the main
// connection's pick); a tunnel wins over a link that came up with it. Twin of
// `nrr_client_logic::adapters::first_run_just_connected`.
function firstRunJustConnected(before, now, skipIndex) {
    var skip = typeof skipIndex === "number" ? skipIndex : -1
    var key = function(row) {
        var id = String(row.persistentId || "")
        return id !== "" ? id : String(row.name || "")
    }
    var up = []
    for (var b = 0; b < (before || []).length; b += 1) {
        var old = before[b]
        if (old && String(old.availability || "") === "available") up.push(key(old))
    }
    var first = -1
    for (var i = 0; i < (now || []).length; i += 1) {
        var row = now[i]
        if (i === skip || !row || String(row.availability || "") !== "available") continue
        if (isOwnFakeIpTunRow(row) || String(row.selectedRole || "") !== "") continue
        if (up.indexOf(key(row)) >= 0) continue
        if (adapterLooksLikeTunnel(row)) return i
        if (first < 0) first = i
    }
    return first
}

// For a picked adapter that is not connected, the other copies of its driver:
// connected ones by index, the rest counted. Twin of
// `nrr_client_logic::adapters::driver_siblings`.
function adapterDriverSiblings(rows, index, role) {
    var found = { live: [], idle: 0 }
    var list = rows || []
    var picked = index >= 0 && index < list.length ? list[index] : null
    if (!picked) return found
    var family = adapterDriverFamily(picked.description)
    if (String(picked.availability || "") === "available" || family === "") return found
    for (var i = 0; i < list.length; i += 1) {
        var row = list[i]
        if (i === index || !row) continue
        if (isOwnFakeIpTunRow(row) || adapterHeldOtherRole(row, role) !== "") continue
        if (adapterDriverFamily(row.description) !== family) continue
        if (String(row.availability || "") === "available") found.live.push(i)
        else found.idle += 1
    }
    return found
}

// The driver a description names, without the ` #N` Windows appends to every
// copy after the first. Twin of `nrr_shared::driver_family`.
function adapterDriverFamily(description) {
    var d = String(description || "").trim()
    var m = /^(.*\s)#([0-9]+)$/.exec(d)
    return (m ? m[1].trim() : d).toLowerCase()
}

// For the down row `index`: null for a lone copy of its driver, else whether
// another copy is up. Twin of `driver_pool` in `nrr_client_logic::adapters`.
function _idleVpnDriverPool(list, index, skip) {
    var family = adapterDriverFamily(list[index].description)
    if (family === "") return null
    var pooled = false
    var up = false
    for (var i = 0; i < list.length; i += 1) {
        var row = list[i]
        if (i === index || i === skip || !row) continue
        if (isOwnFakeIpTunRow(row) || adapterHeldOtherRole(row, "secondary") !== "") continue
        if (adapterDriverFamily(row.description) !== family) continue
        pooled = true
        if (String(row.availability || "") === "available") up = true
    }
    return pooled ? up : null
}

// VPN adapters that are down, once a VPN program was found: `{ rows: [{ index,
// program }], preselect, startVpnFirst }` (-1 for none). Tied by a word to a
// found program, else the untied ones; a copy of a driver with other copies
// beside it is never offered. Picked only as the one down VPN adapter on the
// machine, or the one a program names as its link: among several (any
// drivers) their programs go to `startVpnFirst` instead. Twin of
// `nrr_client_logic::adapters::first_run_idle_vpns`.
function firstRunIdleVpns(rows, programs, skipIndex) {
    var skip = typeof skipIndex === "number" ? skipIndex : -1
    var found = { rows: [], preselect: -1, startVpnFirst: [] }
    var named = []
    var distinct = []
    for (var p = 0; p < (programs || []).length; p += 1) {
        var program = programs[p] || {}
        var label = String(program.displayName || "").trim()
        if (label === "") label = String(program.exePath || "").trim().split(/[\\\/]/).pop().trim()
        label = _linkTieStripExe(label)
        if (label === "") continue
        named.push({ program: program, label: label })
        if (distinct.indexOf(label) < 0) distinct.push(label)
    }
    if (named.length === 0) return found
    var seen = []
    var list = rows || []
    for (var i = 0; i < list.length; i += 1) {
        var row = list[i]
        if (i === skip || !row || String(row.availability || "") === "available") continue
        if (isOwnFakeIpTunRow(row) || adapterHeldOtherRole(row, "secondary") !== "") continue
        if (!adapterLooksLikeTunnel(row)) continue
        var words = _linkTieWords(String(row.name || "") + " " + String(row.description || ""))
        var rowName = _asciiLower(String(row.name || "").trim())
        var owner = ""
        var namesLink = false
        for (var n = 0; n < named.length; n += 1) {
            var c = named[n].program
            var iface = _asciiLower(String(c.interfaceName || "").trim())
            var byLink = iface !== "" && iface === rowName
            if (byLink) namesLink = true
            if (owner === "" && (_linkTieShares(words, c.displayName)
                    || _linkTieShares(words, c.exePath) || byLink))
                owner = named[n].label
        }
        seen.push({
            index: i,
            program: owner !== "" ? owner : (distinct.length === 1 ? distinct[0] : ""),
            tied: owner !== "",
            namedLink: namesLink,
            pooled: namesLink ? null : _idleVpnDriverPool(list, i, skip)
        })
    }
    var idle = function(c) { return { index: c.index, program: c.program } }
    // A program that names its link has said which adapter is the VPN's.
    if (seen.some(function(c) { return c.namedLink })) {
        found.rows = seen.filter(function(c) { return c.namedLink }).map(idle)
        if (found.rows.length === 1) found.preselect = found.rows[0].index
        return found
    }
    var byTie = seen.some(function(c) { return c.tied })
    found.rows = seen.filter(function(c) { return c.tied === byTie && c.pooled === null }).map(idle)
    if (found.rows.length === 1 && seen.length === 1) {
        found.preselect = found.rows[0].index
        return found
    }
    // Several candidates: the programs they may belong to, named ones first;
    // a driver with a copy already up is the VPN that is on, not one to start.
    for (var h = 0; h < seen.length; h += 1) {
        if (seen[h].pooled === true || found.startVpnFirst.indexOf(seen[h].program) >= 0) continue
        found.startVpnFirst.push(seen[h].program)
    }
    if (found.startVpnFirst.some(function(p) { return p !== "" }))
        found.startVpnFirst = found.startVpnFirst.filter(function(p) { return p !== "" })
    return found
}

// The role this adapter holds other than `role`, or "". One adapter cannot
// carry both routes, so a picker for `role` does not offer it.
function adapterHeldOtherRole(row, role) {
    if (!row) return ""
    var held = String(row.selectedRole || "")
    return held !== "" && held !== String(role || "") ? held : ""
}

// Whether an adapter row stays in the list: unavailable ones only when asked
// for, and `search` (any case) in its name, description, address, resolvers
// or type.
function adapterPassesFilter(row, showUnavailable, search) {
    if (!row) return false
    if (!showUnavailable && String(row.availability) === "unavailable") return false
    var q = String(search || "").toLowerCase().trim()
    if (q === "") return true
    var hay = (String(row.name || "") + " "
        + String(row.description || "") + " "
        + String(row.ip || "") + " "
        + String(row.dns || "") + " "
        + String(row.type || "")).toLowerCase()
    return hay.indexOf(q) >= 0
}

// A loopback adapter is a local address space, never a route.
function adapterIsLoopback(row) {
    if (!row) return false
    return [row.name, row.type, row.description, (row.derivedAssessment || {}).classification]
        .some(function (text) { return String(text || "").toLowerCase().indexOf("loopback") >= 0 })
}

// Whether the row names a resolver; the placeholders a row without one
// carries read as none.
function adapterHasConfiguredDns(row) {
    if (!row) return false
    var raw = String(row.dns || "").trim().toLowerCase()
    return raw !== "" && ["—", "-", "none", "(none)", "n/a"].indexOf(raw) < 0
}

// Where `row` stands in the list sorted by `sortBy` ("default", "vpn-like",
// "primary-candidate"): higher first. Bound adapters lead whatever the order,
// loopback sinks.
function adapterSortRank(row, sortBy) {
    if (!row) return -100000
    if (adapterIsLoopback(row)) return -10000
    var role = String(row.selectedRole || "")
    if (role === "primary") return 1000000
    if (role === "secondary") return 900000
    var rec = String((row.recommendation || {})["class"] || "")
    var da = row.derivedAssessment || {}
    var vpn = String(da.vpnTunnelLikelihood || "")
    var virt = String(da.virtualInterfaceLikelihood || "")
    var avail = String(row.availability || "")
    var dns = adapterHasConfiguredDns(row) ? 1 : 0
    if (sortBy === "vpn-like") {
        if (vpn === "likely") return 100 + dns
        if (vpn === "possible") return 60 + dns
        if (virt === "likely") return 40 + dns
        if (virt === "possible") return 25 + dns
        return dns
    }
    if (sortBy === "primary-candidate") {
        if (rec === "preferred-primary") return 100 + dns
        if (rec === "allowed-but-not-recommended") return 40 + dns
        if (rec === "preferred-secondary") return 30 + dns
        if (rec === "not-recommended") return dns
        return 10 + dns
    }
    var score = 0
    if (avail === "available") score += 50
    else if (avail === "requires-check") score += 20
    if (dns === 1) score += 30
    if (rec === "preferred-primary") score += 40
    else if (rec === "preferred-secondary") score += 25
    else if (rec === "allowed-but-not-recommended") score += 10
    return score
}

// Convenience predicate over `unroutableInterfaceReasonSlug`.
function interfaceCannotCarryTrafficOut(row) {
    return unroutableInterfaceReasonSlug(row) !== ""
}

// ---- pending-apply / review summary counting ----

// The values a rules preview names as refused by the service, joined for the
// `{rules}` placeholder; "" when it refuses none.
function refusedRuleValuesText(summary) {
    var signals = summary && summary["risk-signals"]
    if (!signals || typeof signals.length !== "number") return ""
    for (var i = 0; i < signals.length; i += 1) {
        var signal = signals[i]
        if (!signal || signal.kind !== "invalid-rule-value" || !signal.rules) continue
        var values = []
        for (var j = 0; j < signal.rules.length; j += 1) values.push(String(signal.rules[j]))
        return values.join(", ")
    }
    return ""
}

// The service's refusal of a previewed change as `{ code, values }`, or null
// when it would accept the change. A refused preview carries no rule changes,
// so every reader of a preview asks this before calling it empty: refused is
// not "nothing to apply". `values` is "" unless the refusal names rule values.
function previewRefusal(summary) {
    var signals = summary && summary["risk-signals"]
    if (!signals || typeof signals.length !== "number") return null
    for (var i = 0; i < signals.length; i += 1) {
        var signal = signals[i]
        if (!signal) continue
        if (signal.kind === "invalid-rule-value") {
            return { code: "invalid-rule-value", values: refusedRuleValuesText(summary) }
        }
        if (signal.kind === "change-refused") {
            return { code: String(signal.code || "unknown"), values: "",
                     args: signal.args || null }
        }
    }
    return null
}

// How many of the user's rules a loaded rule set takes away: a set loaded to
// replace drops every rule of the covered routes it does not hold itself.
// 0 for a merge and for every other kind of review.
function rulesReplacedByLoad(reviewKind, loadState, summary) {
    if (reviewKind !== "preset-import" || !loadState || loadState.mode === "merge") return 0
    var removed = summary && summary["rules-removed"]
    return removed && typeof removed.length === "number" ? removed.length : 0
}

// A review row's rule as the service spelled it (`<rule>[ (app)][ (<from> →
// <to>)]`), taken apart so its English markers are said in the user's language:
// { rule, app, moved: [from, to] | null, invalid }.
function reviewEntryParts(display) {
    var rule = String(display || "")
    var moved = null
    var open = rule.lastIndexOf(" (")
    if (open >= 0 && rule.charAt(rule.length - 1) === ")") {
        var inside = rule.substring(open + 2, rule.length - 1)
        var arrow = inside.indexOf(" → ")
        var from = arrow >= 0 ? inside.substring(0, arrow) : ""
        var to = arrow >= 0 ? inside.substring(arrow + 3) : ""
        if ((from === "primary" || from === "secondary") && (to === "primary" || to === "secondary")) {
            moved = [from, to]
            rule = rule.substring(0, open)
        }
    }
    var mark = " (app)"
    var app = rule.length > mark.length && rule.substring(rule.length - mark.length) === mark
    if (app) rule = rule.substring(0, rule.length - mark.length)
    return { rule: rule, app: app, moved: moved, invalid: rule === "(no match — invalid rule)" }
}

// The text of a review row's rule in the user's language; `routeLabel(slug)`
// names a route as the rest of the window does.
function reviewEntryText(display, tr, routeLabel) {
    var p = reviewEntryParts(display)
    var text = p.invalid
        ? tr("dialog.review-diff.entry-invalid", "(no match — invalid rule)")
        : p.rule
    if (p.app) text = tr("dialog.review-diff.entry-app", "{rule} (app)").split("{rule}").join(text)
    if (p.moved) {
        var moved = tr("dialog.review-diff.entry-moved", "{rule} ({from} → {to})")
        moved = moved.split("{from}").join(routeLabel(p.moved[0]))
        moved = moved.split("{to}").join(routeLabel(p.moved[1]))
        text = moved.split("{rule}").join(text)
    }
    return text
}

// The locale key and placeholder values of a refusal that names what it
// refused (a network over the tunnel server, a connected network or the
// address pool), or null when the refusal has no such text: the caller then
// shows the code's own text. `args` is the refusal's wire `args`.
function refusalDetail(code, args) {
    if (!args) return null
    var folder = String(args["folder"] || "")
    if (code === "folder-on-both-routes" && folder !== "") {
        return { key: "errors.folder-on-both-routes-named", values: { folder: folder } }
    }
    var network = String(args["network"] || "")
    if (network === "") return null
    var kind = String(args["covers-kind"] || "")
    var covers = String(args["covers"] || "")
    if (code === "network-covers-link" && covers !== ""
            && (kind === "tunnel-server" || kind === "local-network")) {
        return { key: "errors.network-covers-link-" + kind,
                 values: { network: network, covers: covers } }
    }
    if (code === "network-covers-fake-ip-pool") {
        return { key: "errors.network-covers-fake-ip-pool-named",
                 values: { network: network } }
    }
    if (code === "network-on-both-routes") {
        return { key: "errors.network-on-both-routes-named",
                 values: { network: network } }
    }
    return null
}

// `text` with each `{name}` replaced by `values[name]`.
function fillPlaceholders(text, values) {
    var out = String(text)
    for (var name in values) {
        out = out.split("{" + name + "}").join(String(values[name]))
    }
    return out
}

// A wire error code in the user's words; `tr(key, fallback)` is the caller's
// locale lookup. `args` (optional) are the refusal's own values: a refusal that
// names what it refused reads as a sentence about it, else as the code's text.
// Snake-case slugs are accepted, and an unknown one comes back as itself so the
// surface still says something.
function ipcErrorLabel(code, args, tr) {
    var slug = String(code || "").toLowerCase().replace(/_/g, "-")
    if (slug === "") return tr("errors.unknown", "Unknown error")
    var detail = refusalDetail(slug, args)
    if (detail) {
        var sentence = tr(detail.key, "")
        if (sentence && sentence !== detail.key) {
            return fillPlaceholders(sentence, detail.values)
        }
    }
    var key = "errors." + slug
    var localised = tr(key, "")
    if (localised && localised !== key && localised !== "") return localised
    return slug
}

// The words for a `previewRefusal`: the refused values when the service names
// them, else the refusal code's own text.
function previewRefusalText(refusal, tr) {
    if (!refusal) return ""
    if (refusal.values !== "") {
        return tr("risk.signal.invalid-rule-value",
            "A rule contains an invalid value: {rules}").replace("{rules}", refusal.values)
    }
    return ipcErrorLabel(refusal.code, refusal.args, tr)
}

// The first three of `list`, comma-separated, then `moreTemplate` with `{n}`
// filled with how many were left out: a notice naming every one would not fit.
function listSummary(list, moreTemplate) {
    var items = _isList(list) ? list : []
    var shown = []
    for (var i = 0; i < items.length && i < 3; i += 1) shown.push(String(items[i]))
    var text = shown.join(", ")
    if (items.length > 3) {
        text += " " + String(moreTemplate).split("{n}").join(String(items.length - 3))
    }
    return text
}

// A value placed into StyledText. A name learned from DNS or the service may
// carry `<` or `&`; escaped, it reads as itself instead of styling the text.
function escapeMarkup(text) {
    return String(text === undefined || text === null ? "" : text)
        .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
}

// ---- foreign names on screen ----

// Twin of `nrr_shared::display_text`, held to it by the display_text vectors.
// A program name, exe path, adapter name or PTR name someone else wrote, made
// safe to show: every character that executes, reorders or hides text becomes
// a visible "·", and a name above the cap is cut in the middle. DISPLAY ONLY:
// a value that builds or matches a rule never passes through here.
var DISPLAY_TEXT_MAX_CHARS = 512
var _DISPLAY_TEXT_HEAD = 255
var _DISPLAY_TEXT_TAIL = DISPLAY_TEXT_MAX_CHARS - _DISPLAY_TEXT_HEAD - 1

// The set of `needs_substitute`; a lone surrogate, which a Rust string cannot
// hold, is flagged too.
function _displayNeedsSubstitute(cp) {
    if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) return true
    if (cp >= 0xd800 && cp <= 0xdfff) return true
    if (cp === 0x061c || cp === 0x200e || cp === 0x200f) return true
    if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return true
    if (cp === 0x00ad || cp === 0x034f || cp === 0x180e || cp === 0xfeff) return true
    if ((cp >= 0x200b && cp <= 0x200d) || (cp >= 0x2060 && cp <= 0x2064)) return true
    if (cp >= 0x206a && cp <= 0x206f) return true
    if ((cp >= 0x1bca0 && cp <= 0x1bca3) || (cp >= 0x1d173 && cp <= 0x1d17a)) return true
    if (cp === 0x115f || cp === 0x1160 || cp === 0x3164 || cp === 0xffa0) return true
    if (cp === 0x2028 || cp === 0x2029 || (cp >= 0xfff9 && cp <= 0xfffb)) return true
    return (cp >= 0xe0000 && cp <= 0xe007f) || (cp >= 0xe0100 && cp <= 0xe01ef)
}

// UTF-16 index after `count` code points from `from`.
function _displayAdvance(s, from, count) {
    var i = from
    for (var n = 0; n < count && i < s.length; n += 1) i += s.codePointAt(i) > 0xffff ? 2 : 1
    return i
}

// UTF-16 index `count` code points before the end.
function _displayBackFromEnd(s, count) {
    var j = s.length
    for (var n = 0; n < count && j > 0; n += 1) {
        j -= 1
        var unit = s.charCodeAt(j)
        if (unit >= 0xdc00 && unit <= 0xdfff && j > 0) {
            var lead = s.charCodeAt(j - 1)
            if (lead >= 0xd800 && lead <= 0xdbff) j -= 1
        }
    }
    return j
}

function _displaySubstituted(s, from, to) {
    var out = ""
    var start = from
    var i = from
    while (i < to) {
        var cp = s.codePointAt(i)
        var width = cp > 0xffff ? 2 : 1
        if (_displayNeedsSubstitute(cp)) {
            out += s.substring(start, i) + "·"
            start = i + width
        }
        i += width
    }
    return out + s.substring(start, to)
}

// A log line's category or event type in the reader's language: `prefix` plus
// the slug in key form (`dns_resolver`, `cache.store` -> `dns-resolver`,
// `cache-store`). A slug with no name yet shows as it is.
function logSlugText(tr, prefix, slug) {
    var raw = String(slug || "")
    if (raw === "") return ""
    var key = raw.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "")
    return key === "" ? raw : tr(prefix + key, raw)
}

function displayText(value) {
    var s = value === undefined || value === null ? "" : String(value)
    if (_displayAdvance(s, 0, DISPLAY_TEXT_MAX_CHARS) >= s.length) {
        return _displaySubstituted(s, 0, s.length)
    }
    var headEnd = _displayAdvance(s, 0, _DISPLAY_TEXT_HEAD)
    var tailStart = _displayBackFromEnd(s, _DISPLAY_TEXT_TAIL)
    return _displaySubstituted(s, 0, headEnd) + "…" + _displaySubstituted(s, tailStart, s.length)
}

// `displayText` over each item of a list; anything else is an empty list.
function displayTextList(list) {
    var out = []
    if (!_isList(list)) return out
    for (var i = 0; i < list.length; i += 1) out.push(displayText(list[i]))
    return out
}

// What a screen reader gets from a StyledText body: the emphasis tags dropped
// and the entities `escapeMarkup` wrote turned back into their characters.
function markupToPlain(text) {
    return String(text === undefined || text === null ? "" : text)
        .replace(/<\/?[a-z]+>/gi, "")
        .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&")
}

// ---- "Don't show…" for whole notice kinds ----

// Notice kinds a user may silence, each with the title it is listed under.
// Mirrors `NoticeKind` in nrr-domain, which refuses any other slug.
var MUTABLE_NOTICE_KINDS = {
    "block-notice-backlog": ["notifications.block-notice.backlog.title",
        "Blocked while the app was closed"],
    "external-address": ["tray.external-address.title", "Additional route connected"],
    "enforcement-restored": ["notifications.enforcement.restored.title",
        "Routing is working again"],
    "unassigned-tunnel": ["notifications.unassigned-tunnel.title",
        "The additional connection is not chosen"],
    "local-networks": ["notifications.local-networks.title", "A local network was found"],
    "rules-drift": ["tray.rules-drift.title", "Your rules files differ from what is applied"],
    "secondary-down": ["notifications.enforcement.secondary-down.title",
        "The additional connection is not up"],
    "routes-held": ["notifications.routes-held.title",
        "Some addresses follow another user's connection"],
    "traffic-carried": ["notifications.traffic-carried.title",
        "Your traffic goes through another user's tunnel"],
    "site-not-opening": ["settings.notifications.site-not-opening",
        "A site does not open (told even while the tray is closed)"],
    "link-keeps-dropping": ["notifications.link-keeps-dropping.title",
        "A connection keeps dropping"]
}

// How long each answer of the chooser holds; 0 is "until lifted".
var NOTICE_MUTE_CHOICES_MS = {
    "1d": 24 * 60 * 60 * 1000,
    "7d": 7 * 24 * 60 * 60 * 1000,
    "30d": 30 * 24 * 60 * 60 * 1000,
    "forever": 0
}

// The [titleKey, titleEn] Settings lists notice `kind` under, or null when it
// is not listed. The site notice is listed where the tray can be started to
// tell it, and wherever a mute of it holds (the tray's card sets one on any
// platform and only this row lifts it); there it makes no closed-tray promise.
// Twin of `nrr_client_logic::notice_mutes::notice_kind_row`.
function noticeKindRow(kind, siteNoticeWithoutTray, muted) {
    var key = String(kind)
    if (!Object.prototype.hasOwnProperty.call(MUTABLE_NOTICE_KINDS, key)) return null
    if (key !== "site-not-opening" || siteNoticeWithoutTray === true)
        return MUTABLE_NOTICE_KINDS[key]
    return muted === true ? ["tray.site-not-opening.title", "A site does not open"] : null
}

// Keys of the route overlaps a rule saved from the rule dialog settles by
// itself: the saved rule sits inside a wider rule of the other route and wins,
// which is how an exception is written. A tie, an intersection or a new wide
// rule swallowing an older narrow one still asks.
function overlapsConfirmedByOwnEdit(overlaps, editedRuleIds) {
    var ids = []
    for (var i = 0; i < (editedRuleIds || []).length; i += 1) ids.push(String(editedRuleIds[i]))
    var out = []
    for (var k = 0; k < (overlaps || []).length; k += 1) {
        var o = overlaps[k]
        if (!o || o.kind !== "nested" || o["block-wins-tie"] === true) continue
        if (ids.indexOf(String((o.winner || {})["rule-id"])) >= 0) out.push(String(o.key))
    }
    return out
}

// The one notice for `?` rules that work only on the other route, from the
// service's verdict list in its order: every id still waiting (what "Move"
// and "Not now" act on), the first five as value and target route, and how
// many are not named. Null when nothing waits.
function verifyVerdictNotice(verdicts) {
    var shownMax = 5
    var ids = []
    var shown = []
    for (var i = 0; i < (verdicts || []).length; i += 1) {
        var v = verdicts[i]
        if (!v || v.dismissed === true) continue
        ids.push(String(v["rule-id"] || ""))
        if (shown.length < shownMax)
            shown.push({ value: String(v.value || ""), to: String(v["to-route"] || "") })
    }
    if (ids.length === 0) return null
    return { ids: ids, shown: shown, more: ids.length - shown.length }
}

// What the service's `apply` health message opens with when the resolver
// could not hand the system DNS back (`SYSTEM_DNS_NOT_RESTORED` in nrr-shared).
var SYSTEM_DNS_NOT_RESTORED = "system DNS could not be restored"

// Whether a health answer says the system DNS was not restored. Twin of
// `nrr_client_logic::system_dns::not_restored`.
function systemDnsNotRestored(health) {
    var components = (health && health.components) || []
    if (!Array.isArray(components)) return false
    return components.some(function(c) {
        return !!c && c.component === "apply"
            && !!c.message && String(c.message).indexOf(SYSTEM_DNS_NOT_RESTORED) >= 0
    })
}

// One reading of that state, from a push or a health answer: raise the notice
// when the state appears, keep a dismissed one down while it lasts. Twin of
// `nrr_client_logic::system_dns::notice_step`.
function systemDnsNoticeStep(wasRaised, notRestored) {
    var now = notRestored === true
    return { raise: now && wasRaised !== true, raised: now }
}

// What the `adapters` health message opens with when a full-tunnel VPN lets
// only its own resolver answer (`DNS_ONLY_FOREIGN_RESOLVER` in nrr-shared).
var DNS_ONLY_FOREIGN_RESOLVER = "only another VPN's DNS server answers"

// Twin of `nrr_client_logic::system_dns::upstream_foreign_only`.
function dnsUpstreamForeignOnly(health) {
    var components = (health && health.components) || []
    if (!Array.isArray(components)) return false
    return components.some(function(c) {
        return !!c && c.component === "adapters"
            && !!c.message && String(c.message).indexOf(DNS_ONLY_FOREIGN_RESOLVER) === 0
    })
}

// Twin of `nrr_client_logic::system_dns::foreign_only_notice_step`.
function dnsUpstreamForeignNoticeStep(wasRaised, foreignOnly) {
    return systemDnsNoticeStep(wasRaised, foreignOnly)
}

// What the `policy` health message opens with while a stored rule book cannot
// be read (`RULES_BOOK_UNREADABLE` in nrr-shared).
var RULES_BOOK_UNREADABLE = "a stored rule book could not be read"

// Whether a health answer says the last applied rules are held because a
// stored book could not be read. Twin of
// `nrr_client_logic::diagnostics::rules_book_unreadable`.
function rulesBookUnreadable(health) {
    var components = (health && health.components) || []
    if (!Array.isArray(components)) return false
    return components.some(function(c) {
        return !!c && c.component === "policy"
            && !!c.message && String(c.message).indexOf(RULES_BOOK_UNREADABLE) === 0
    })
}

// One reading of whether the user's own saved rules cannot be read, from its
// push or the snapshot: raise the notice when that appears, keep a dismissed
// one down while it lasts. Twin of
// `nrr_client_logic::diagnostics::rules_book_notice_step`.
function rulesBookNoticeStep(wasRaised, unreadable) {
    return systemDnsNoticeStep(wasRaised, unreadable)
}

// "Don't show" for the application-rule notice, per program AND problem:
// entries `<state>:<program>` joined by `|`. An entry without a known state
// predates states and stands for a program that was not found. Twins of
// `nrr_client_logic::app_notice_ack`.
function _appNoticeAckEntry(token) {
    var states = ["not-found", "unrouted"]
    for (var i = 0; i < states.length; i += 1)
        if (token.indexOf(states[i] + ":") === 0) return token
    return "not-found:" + token
}

function _appNoticeAcked(ack) {
    var out = []
    var tokens = String(ack || "").split("|")
    for (var i = 0; i < tokens.length; i += 1)
        if (tokens[i] !== "") out.push(_appNoticeAckEntry(tokens[i]))
    return out
}

function _appNoticeCurrent(notFound, unrouted) {
    var out = []
    var missing = notFound || []
    for (var i = 0; i < missing.length; i += 1) out.push("not-found:" + String(missing[i]))
    var found = unrouted || []
    for (var j = 0; j < found.length; j += 1) out.push("unrouted:" + String(found[j]))
    return out
}

// Whether every current problem was acknowledged before.
function appNoticeCoveredByAck(ack, notFound, unrouted) {
    var acked = _appNoticeAcked(ack)
    if (acked.length === 0) return false
    var current = _appNoticeCurrent(notFound, unrouted)
    for (var i = 0; i < current.length; i += 1)
        if (acked.indexOf(current[i]) < 0) return false
    return true
}

// The acknowledgement after "Don't show": the old entries in today's spelling
// plus every current problem, sorted and without repeats.
function appNoticeAckUnion(ack, notFound, unrouted) {
    var all = _appNoticeAcked(ack).concat(_appNoticeCurrent(notFound, unrouted))
    all.sort()
    var out = []
    for (var i = 0; i < all.length; i += 1)
        if (i === 0 || all[i] !== all[i - 1]) out.push(all[i])
    return out.join("|")
}

// Whether the rules applying again after `previous` is worth the "routing works
// again" line: finishing the first setup (`no-policy`) is not a recovery. Twin
// of `nrr_client_logic::enforcement_notice::restore_is_news`.
function enforcementRestoreIsNews(previous) {
    return String(previous || "") !== "no-policy"
}

// What the additional connection being down means, by leak protection. Twin
// of `nrr_client_logic::enforcement_notice::secondary_down_body_key`.
function enforcementSecondaryDownBodyKey(leakProtection) {
    var level = String(leakProtection || "")
    if (level === "off") return "notifications.enforcement.secondary-down.body-off"
    if (level === "everything") return "notifications.enforcement.secondary-down.body-everything"
    return "notifications.enforcement.secondary-down.body"
}

// The body of an adapter-choice notice naming `count` adapters. Twin of
// `nrr_client_logic::enforcement_notice::adapter_choice_body_key`.
function enforcementAdapterChoiceBodyKey(count) {
    return Number(count) === 1
        ? "notifications.enforcement.adapter-choice.body-one"
        : "notifications.enforcement.adapter-choice.body"
}

// One reading of the service manager's state for a client that watched the
// service run: a stop nobody asked for raises the notice once and offers the
// recoveries; a stop the user made stays silent. Twin of
// `nrr_client_logic::service_loss::step`.
function serviceLossStep(wasRaised, status, wasRunning, stopExpected, canRestore) {
    var lost = status === "stopped" && wasRunning === true && stopExpected !== true
    var actions = []
    if (lost) {
        actions.push("start-service")
        if (canRestore === true) actions.push("restore-network")
    }
    return { raise: lost && wasRaised !== true, raised: lost, actions: actions }
}

// The banner kind for a failed health read. Only an unexplained drop is
// sharpened by the service manager's slug (`_serviceStatusSlug`): the client
// alone cannot tell "stopped" or "not installed" from "no answer". Same
// decision as the terminal UI's `Link::from_status`.
function offlineBackendKind(kind, serviceManagerSlug) {
    if (kind !== "disconnected") return kind
    if (serviceManagerSlug === "not-installed") return "service-not-installed"
    if (serviceManagerSlug === "stopped") return "service-stopped"
    return kind
}

// Whether a move between two banner kinds is news for the progress log: the
// offline kinds differ only in what the service manager said about the same
// outage.
function backendOutageContinues(prevKind, kind) {
    var offline = ["disconnected", "service-stopped", "service-not-installed"]
    return offline.indexOf(prevKind) >= 0 && offline.indexOf(kind) >= 0
}

// The wait before sending a write again after it failed with `code`, or -1 to
// give up. Only "no answer in time" is worth repeating: the service was busy.
// Callers repeat only a write that names its own keys (`apply-only`), so a
// repeat of one that did land changes nothing.
var BUSY_RETRY_DELAYS_MS = [2000, 5000]
function busyRetryDelayMs(code, attemptsMade) {
    var c = String(code || "")
    if (c !== "timeout" && c !== "rpc-timed-out") return -1
    var n = Number(attemptsMade)
    return n >= 0 && n < BUSY_RETRY_DELAYS_MS.length ? BUSY_RETRY_DELAYS_MS[n] : -1
}

// The shipped binaries the service reports as not installed
// (`third-party.components.list` rows), as `{ key, name, feature }`. A file
// that is there but does not match is a different message, and an asset has
// nothing on disk to miss.
function missingShippedComponents(rows) {
    var out = []
    var list = Array.isArray(rows) ? rows : []
    for (var i = 0; i < list.length; i += 1) {
        var r = list[i] || {}
        if (r.kind !== "binary" || r.verdict !== "missing") continue
        out.push({ key: String(r.key || ""), name: String(r.displayName || r.key || ""),
                   feature: String(r.requiredFor || "") })
    }
    return out
}

// A network this computer forwards for: WSL's adapter (`vEthernet (WSL)`, or
// `vEthernet (WSL (Hyper-V firewall))` on newer builds) or a Linux container or
// VM bridge. Twin of `nrr_client_logic::forwarded::is_forwarding_adapter_name`.
var FORWARDING_BRIDGE_PREFIXES = ["docker", "br-", "virbr", "lxcbr", "lxdbr", "incusbr",
    "cni-podman", "podman"]
function isForwardingAdapterName(name) {
    if (typeof name !== "string") return false
    if (name.slice(0, 14).toLowerCase() === "vethernet (wsl") return true
    for (var i = 0; i < FORWARDING_BRIDGE_PREFIXES.length; ++i) {
        if (name.indexOf(FORWARDING_BRIDGE_PREFIXES[i]) === 0) return true
    }
    return false
}

// Whether any live interface row is such a network. Twin of
// `forwarded::forwarding_present`.
function forwardingPresent(rows) {
    var list = rows || []
    for (var i = 0; i < list.length; ++i) {
        if (list[i] && isForwardingAdapterName(list[i].name)) return true
    }
    return false
}

// Ask when such a network appears unanswered for a user with an additional
// route; a dismissed request stays down while it stays up, and it coming up
// again asks again. Twin of `forwarded::notice_step`.
function forwardedNoticeStep(wasRaised, present, routed, answer) {
    var waiting = present === true && routed === true
        && !(typeof answer === "string" && answer !== "")
    return { raise: waiting && wasRaised !== true, raised: waiting }
}

// The one summary of blocks the service kept while no surface was open: every
// entry counted, the first five distinct destinations named, and the largest
// id read, which is what the acknowledgement covers. Null when there are none.
function blockNoticeBacklog(entries) {
    var shownMax = 5
    var list = entries || []
    if (list.length === 0) return null
    var throughId = 0
    var destinations = []
    for (var i = 0; i < list.length; i += 1) {
        var id = Number(list[i].id || 0)
        if (id > throughId) throughId = id
        var dest = String(list[i].destination || "")
        if (dest !== "" && destinations.indexOf(dest) < 0) destinations.push(dest)
    }
    var shown = destinations.slice(0, shownMax)
    return {
        count: list.length,
        throughId: throughId,
        shown: shown,
        more: destinations.length - shown.length
    }
}

// Whether a block notice of this reason offers "To additional route": a
// downed route already has a rule, and a switch governs IPv6 and the
// encrypted-DNS lockdown. Twin of `block_notices::offers_route`.
function blockNoticeOffersRoute(reason) {
    var r = String(reason || "")
    return r !== "route-unavailable" && r !== "ipv6-blocked" && r !== "dns-lockdown"
}

// Warnings ahead of everything else, each group in the order given: what
// needs the user's hand must not sit under the news.
function noticesWarningsFirst(notices) {
    var warnings = []
    var rest = []
    for (var i = 0; i < (notices || []).length; i += 1) {
        var n = notices[i]
        if (n && n.severity === "warning") warnings.push(n)
        else rest.push(n)
    }
    return warnings.concat(rest)
}

// Whether a `block-notices.mutes.list` answer silences notice `kind` at `nowMs`.
function noticeKindMuted(mutes, kind, nowMs) {
    var list = mutes || []
    for (var i = 0; i < list.length; i += 1) {
        var mute = list[i] || {}
        var scope = mute.scope || {}
        if (scope.kind !== "notice" || String(scope.notice || "") !== String(kind)) continue
        var until = Number(mute["until-unix-ms"] || 0)
        if (!(until > 0) || nowMs < until) return true
    }
    return false
}

// The `block-notices.mutes.set` request for a chooser answer, or null for an
// answer the chooser does not offer. "Until lifted" leaves the deadline off.
function noticeMuteRequest(kind, choice, nowMs) {
    if (!MUTABLE_NOTICE_KINDS.hasOwnProperty(String(kind))) return null
    if (!NOTICE_MUTE_CHOICES_MS.hasOwnProperty(String(choice))) return null
    var req = { "scope": { "kind": "notice", "notice": String(kind) } }
    var span = NOTICE_MUTE_CHOICES_MS[choice]
    if (span > 0) req["until-unix-ms"] = nowMs + span
    return req
}

// Whether the "new version" notice shows for `offer` ({latestVersion, url} or
// null). A dismissed release stays hidden; the offer is always the newest one
// the release page names, so any other version is a newer release.
function updateOfferShown(offer, dismissedVersion) {
    if (!offer || !offer.latestVersion) return false
    return String(offer.latestVersion) !== String(dismissedVersion || "")
}

// Completion and full application are separate promises.
function operationOutcome(ok, status) {
    if (!ok || !status) return null
    var state = String(status.state || "")
    if (state === "completed") {
        var result = status.result
        if (!result || result.outcome === undefined) return ""
        switch (result.outcome) {
        case "applied-with-drift": return "applied-with-drift"
        case "activated":
        case "safe-disabled":
        case "already-safe-disabled":
        case "audit-chain-restarted":
        case "alert-acknowledged":
        case "alert-resolved":
        case "alert-unchanged": return ""
        default: return "application-unconfirmed"
        }
    }
    if (state === "failed") return String((status.error && status.error.code) || "unknown")
    return null
}

// The `args` of a failed operation's error: what the localized text of its
// code substitutes. Empty when the answer carries none.
function operationFailureArgs(status) {
    return (status && status.error && status.error.args) || null
}

// What a safe-rollback dry-run answered. `phase` is "ready" (a `target` and
// the `token` that restores it), "none" (nothing to roll back to) or "error"
// (`code` says why).
function rollbackDryRunVerdict(ok, answer, code) {
    var verdict = { phase: "error", token: "", target: null, code: "" }
    if (!ok) {
        verdict.code = String(code || "unknown")
        return verdict
    }
    var a = answer || {}
    if (a.error) {
        verdict.code = String(a.error.code || "unknown")
        return verdict
    }
    var token = String(a["confirmation-token"] || "")
    if (token !== "" && a.target) {
        verdict.phase = "ready"
        verdict.token = token
        verdict.target = a.target
    } else if (token === "" && !a.target) {
        verdict.phase = "none"
    } else {
        verdict.code = "bad-response"
    }
    return verdict
}

// Whether a `snapshot.diagnostics.get` status is the service saying it could
// not read its alert store (as opposed to no answer at all).
function securityAlertsUnreadable(status) {
    if (!status || status.stale === true) return false
    var security = status.security_status
    return !security || security.alerts_readable !== true
}

// The alert list of a `snapshot.diagnostics.get` status, in the shape the
// launch context carries it. null when the status is no answer from the
// service, or the service could not read its alerts: an empty list from a
// failed read must not clear the alerts shown.
function securityAlertItemsFromStatus(status) {
    if (!status || status.stale === true) return null
    if (securityAlertsUnreadable(status)) return null
    var alerts = status.active_alerts
    if (!alerts || typeof alerts.length !== "number") return null
    var items = []
    for (var i = 0; i < alerts.length; i++) {
        var a = alerts[i]
        if (!a) continue
        items.push({
            alertId: String(a.alert_id || ""),
            kind: String(a.kind || ""),
            state: String(a.state || ""),
            createdAt: Number(a.created_at || 0),
            updatedAt: Number(a.updated_at || 0),
            reasonCode: String(a.reason_code || ""),
            raisedFile: String(a.raised_file || ""),
            requiresAction: a.requires_action === true
        })
    }
    return items
}

// Verdict on an alert acknowledgement from a `snapshot.diagnostics.get`
// answer: "" once the service no longer lists `alertId` as active, "unknown"
// while it still does, `failureCode` (or "unknown") when the answer carries
// no readable list — an empty list from an unreadable store proves nothing.
function alertAckOutcome(status, alertId, failureCode) {
    var alerts = securityAlertItemsFromStatus(status)
    if (alerts === null) return String(failureCode || "unknown")
    for (var i = 0; i < alerts.length; i++) {
        if (alerts[i].alertId === String(alertId) && alerts[i].state === "active")
            return "unknown"
    }
    return ""
}

// Whether a diagnostics snapshot in the launch-context shape is the service's
// own answer, as opposed to a placeholder or preview content.
function diagnosticsSnapshotIsLive(snapshot) {
    return !!snapshot && snapshot.origin === "service" && snapshot.stale !== true
}

function applicationRecoveryFreshness(hasCard, live, connected, readFailed) {
    if (!hasCard) return "unknown"
    return live && connected && !readFailed ? "current" : "stale"
}

function applicationRecoveryHasComponentResult(components) {
    return [components.filters, components.routes, components.dns].some(function(outcome) {
        return outcome && outcome !== "unknown"
    })
}

// What to do with a request to re-read the diagnostics snapshot: "read",
// "queue" it behind the read in flight, or "skip" it. Only a page-open request
// (`forced` false) is throttled, and only by the last LIVE answer: a failed
// read leaves the next opening free to try again.
function diagnosticsReadDecision(inFlight, forced, lastLiveAtMs, nowMs, throttleMs) {
    if (inFlight) return "queue"
    if (forced) return "read"
    var last = Number(lastLiveAtMs) || 0
    // A clock set back must not hold the page on old data until it catches up.
    if (last > 0 && nowMs >= last && nowMs - last < throttleMs) return "skip"
    return "read"
}

function _nullIfAbsent(value) {
    return value === undefined ? null : value
}

// `current` (launch-context shape) with its cards replaced from a
// `snapshot.diagnostics.get` status; null when the status is no live answer,
// so a failed or stale read never wipes what is shown. The alert fields are
// kept: the alert list is the window's own state, merged separately.
function diagnosticsSnapshotMerged(current, status) {
    if (!status || status.stale === true || status.origin === "unavailable") return null
    var health = status.service_health || {}
    var security = status.security_status || {}
    var cache = status.cache_health || {}
    var logs = status.log_health || {}
    var next = {}
    var base = current || {}
    for (var key in base) next[key] = base[key]
    next.overallHealthy = status.overall_healthy === true
    next.stale = false
    next.origin = String(status.origin || "service")
    next.missingCapabilities = Array.isArray(status.missing_capabilities)
        ? status.missing_capabilities.map(String)
        : []
    var tamper = status.dns_tamper || {}
    next.dnsTamper = {
        affectedHosts: Number(tamper.affected_hosts || 0),
        examples: Array.isArray(tamper.examples) ? tamper.examples.map(String) : []
    }
    var recovery = status.application_recovery
    next.applicationRecovery = recovery ? {
        outcome: recovery.outcome,
        attempt: _nullIfAbsent(recovery.attempt),
        components: recovery.components || {},
        recoveryAction: recovery.recovery_action
    } : null
    next.serviceHealth = {
        state: String(health.state || ""),
        activeRevisionId: _nullIfAbsent(health.active_revision_id),
        pendingChanges: Number(health.pending_changes || 0),
        startRelativeToSignIn: String(health.start_relative_to_sign_in || "unknown"),
        startSignInGapMs: _nullIfAbsent(health.start_sign_in_gap_ms)
    }
    next.securityStatus = {
        auditChainOk: security.audit_chain_ok === true,
        activeAlertCount: Number(security.active_alert_count || 0),
        auditWriteHealthy: security.audit_write_healthy === true
    }
    next.cacheHealth = {
        entryCount: Number(cache.entry_count || 0),
        healthy: cache.healthy === true
    }
    next.logHealth = {
        dirWritable: logs.dir_writable === true,
        totalSizeBytes: Number(logs.total_size_bytes || 0),
        auditSizeBytes: Number(logs.audit_size_bytes || 0),
        fileCount: Number(logs.file_count || 0),
        droppedCount: Number(logs.dropped_count || 0),
        lastCleanupAt: _nullIfAbsent(logs.last_cleanup_at)
    }
    return next
}

// Storage and audit-chain view of Settings -> Diagnostics and logs, read from
// the window's diagnostics snapshot. A card the snapshot lacks yields an empty
// object, which the page draws exactly as it drew a missing launch-context key.
function diagnosticsStorageView(snapshot) {
    var logs = snapshot ? snapshot.logHealth : null
    var security = snapshot ? snapshot.securityStatus : null
    return {
        storageHealth: logs ? {
            logsSizeBytes: logs.totalSizeBytes,
            auditSizeBytes: logs.auditSizeBytes,
            logFileCount: logs.fileCount,
            droppedEvents: logs.droppedCount,
            lastCleanup: logs.lastCleanupAt,
            dirWritable: logs.dirWritable
        } : {},
        auditChain: security ? { verified: security.auditChainOk } : {}
    }
}

// A preview confirms stored intent, never the installed network policy.
function previewOutcome(summary, unchanged) {
    var refusal = previewRefusal(summary)
    if (refusal) return refusal.code
    return unchanged(summary) ? "application-unconfirmed" : "unknown"
}

// True when a dry-run review summary carries no rule changes and no
// changed-fields. `summary` arrives from the C++ bridge as a QVariantMap whose
// nested arrays surface as QVariantList (NOT a JS Array), so `Array.isArray()`
// returns false for them even though they expose a numeric `.length` and
// indexing -- the old `Array.isArray(arr) ? arr.length : 0` counted ZERO
// changes for every live-IPC summary (a genuine 296-rule diff read as "nothing
// to apply"). Count by `.length` directly so both native JS arrays
// (mock/preview backends) and the bridge's QVariantList (live service) work.
function reviewSummaryIsEmpty(summary) {
    if (!summary) return true
    var len = function(key) {
        var arr = summary[key]
        return (arr !== undefined && arr !== null && typeof arr.length === "number")
            ? arr.length : 0
    }
    var ruleChanges = len("rules-added") + len("rules-removed")
        + len("rules-modified") + len("rules-retargeted")
    if (ruleChanges > 0) return false
    if (len("changed-fields") > 0) return false
    return true
}

// `{ added, removed, changed }` rule counts of a review summary, bucketed the
// way the review dialog shows them (modified and retargeted are both
// "changed"). Counted by `.length` for the same QVariantList reason as above.
function reviewSummaryRuleCounts(summary) {
    var len = function(key) {
        var arr = summary ? summary[key] : null
        return (arr !== undefined && arr !== null && typeof arr.length === "number")
            ? arr.length : 0
    }
    return {
        added: len("rules-added"),
        removed: len("rules-removed"),
        changed: len("rules-modified") + len("rules-retargeted")
    }
}

// Parse a parked pending-apply `summary-json` text into
// { added, removed, modified, total }. Best-effort: a corrupted or missing
// summary just renders as zeros.
function parsePendingSummaryCounts(summaryJsonText) {
    var out = { added: 0, removed: 0, modified: 0, total: 0 }
    if (!summaryJsonText) return out
    try {
        var obj = JSON.parse(String(summaryJsonText))
        if (Array.isArray(obj["rules-added"])) out.added = obj["rules-added"].length
        if (Array.isArray(obj["rules-removed"])) out.removed = obj["rules-removed"].length
        if (Array.isArray(obj["rules-modified"])) out.modified = obj["rules-modified"].length
        if (typeof obj["total-rules"] === "number") out.total = obj["total-rules"]
    } catch (e) {
        // Best-effort -- corrupted summary just renders as zeros.
    }
    return out
}

// ---- route.policy.update -- the ONE wire-field declaration ----
//
// `route.policy.update` is a FULL-REPLACEMENT request: every field the payload
// leaves out falls back to the server's serde default, silently resetting
// whatever the user had configured. Two failure modes followed from that, and
// both were shipped more than once:
//   * a builder forgot a field (the route-binding clobber), and
//   * a default was spelled out twice and the two spellings drifted apart
//     (the panel showed ON while the request sent `false`).
// Everything below exists so neither can happen silently again. Each wire key
// and its default is declared HERE, once, for every builder in both the GUI and
// the tray process; `route_policy_wire_contract.rs` in `shared/contracts/tests`
// pins this table against the Rust DTO so a contract change that is not
// mirrored here fails `cargo test`, not a hardware run.
//
// A value here MUST equal the serde default of the same field in
// `nrr_shared::ipc_payloads::RoutePolicyUpdateRequest` -- the Rust side is
// normative, this table is the mirror.

// Wire key -> value used when the live snapshot does not carry the key.
// `binding-source` is deliberately absent: it is not preserved from the
// snapshot but always stamped by the writer (see `buildFullRoutePolicyReq`).
// Main-link probing keys are listed here for the same reason as every other
// field: a request that omits a key sends its default, so a panel writing ANY
// key would otherwise reset the ones it does not mention.
// `mode` and `leak-protection` have no wire default; theirs is what a user with
// no saved policy starts from, the service's own default for them.
var ROUTE_POLICY_FIELD_DEFAULTS = {
    "mode": "prefer-primary",
    "leak-protection": "sites",
    "kill-switch-protocols": 127,
    "allow-dns-over-primary": true,
    "include-subdomains": true,
    "shared-ip-policy": "majority-of-ip",
    "resolve-hosts-bypass": true,
    "doh-lockdown-enabled": false,
    "doh-lockdown-scope": "leak-protection-only",
    "doh-lockdown-auto": true,
    "browser-history-auto-seed": false,
    "kill-switch-strict-shared-ips": true,
    "auto-rules-mode": "suggest",
    "auto-rules-eager-delivery-names": false,
    "primary-probe-auto": false,
    "primary-probe-timeout-ms": 1500,
    "primary-probe-max-targets": 8,
    "primary-probe-repeat-secs": 300,
    "local-networks-auto-accept": false,
    "zone-priority-over-ip": false,
    "short-name-completion": false,
    "short-name-suffix": "",
    "app-rules-take-all-addresses": false,
    "forwarded-outage": "",
    "external-address-auto-check": true
}

// Keys the policy SNAPSHOT carries but the update REQUEST must not: they are
// written through their own dedicated operation and the request DTO has no
// field for them.
var ROUTE_POLICY_SNAPSHOT_ONLY_KEYS = ["secondary-link-provider-apps", "doh-lockdown-effective"]

// Wire key -> the preference that mirrors it for a launch without the service.
// A mirror follows a write the service confirmed and nothing else: written
// ahead of the write, a declined prompt left it ON while the service held
// OFF, and every later visit to the panel re-sent the stale value.
var ROUTE_POLICY_PREF_MIRRORS = {
    "mode": "routeBehaviorMode",
    "kill-switch-protocols": "routeKillSwitchProtocols",
    "allow-dns-over-primary": "routeAllowDnsOverPrimary",
    "include-subdomains": "routeIncludeSubdomains",
    "shared-ip-policy": "routeSharedIpPolicy",
    "resolve-hosts-bypass": "routeResolveHostsBypass"
}

// The preferences patch a confirmed write leaves behind: the mirrored keys
// among `keys`, at the value `req` sent. Empty when the write named none.
function routePolicyPrefMirrorPatch(req, keys) {
    var patch = {}
    var list = keys || []
    for (var i = 0; i < list.length; i += 1) {
        var pref = ROUTE_POLICY_PREF_MIRRORS[list[i]]
        if (pref === undefined) continue
        var value = (req || {})[list[i]]
        if (value === undefined || value === null) continue
        patch[pref] = value
    }
    return patch
}

// Bit masks for the numeric wire fields (the protocol bitmask is the only one).
// A masked value is a selection only when it sets a bit that blocks something
// and nothing outside its mask, the rule of
// `nrr_shared::ipc_payloads::is_valid_kill_switch_protocols`; anything else
// reads as the default rather than being masked into meaning.
// `enforced` are the bits that block something: "Other" (64) blocks nothing.
var KILL_SWITCH_PROTOCOLS_ENFORCED = 0x3F
var ROUTE_POLICY_FIELD_MASKS = {
    "kill-switch-protocols": { all: 0x7F, enforced: KILL_SWITCH_PROTOCOLS_ENFORCED }
}

// Every default route the service accepts.
var DEFAULT_ROUTES = ["prefer-primary", "prefer-secondary-when-available"]

// Every leak-protection level, weakest first.
var LEAK_PROTECTION_LEVELS = ["off", "sites", "everything"]

// Legal values of the slug fields, weakest first. A value outside them reads as
// the weakest: a damaged level never reads as protection nobody chose.
var ROUTE_POLICY_FIELD_CHOICES = {
    "leak-protection": ["off", "sites", "everything"]
}

// Normalise ONE route-policy value to the shape the wire expects, using the
// declared default to pick the coercion. Absent / null / empty reads as the
// default, so a snapshot value, a parked offline intent and a QML literal all
// stay comparable with `===`.
function routePolicyCoerce(key, raw) {
    var def = ROUTE_POLICY_FIELD_DEFAULTS[key]
    if (def === undefined) return raw
    if (raw === undefined || raw === null || raw === "") return def
    if (typeof def === "boolean") return raw === true
    if (typeof def === "number") {
        var mask = ROUTE_POLICY_FIELD_MASKS[key]
        var n = raw | 0
        if (mask === undefined) return n
        return ((n & mask.enforced) === 0 || (n & ~mask.all) !== 0) ? def : n
    }
    var text = String(raw)
    var choices = ROUTE_POLICY_FIELD_CHOICES[key]
    if (choices && choices.indexOf(text) < 0) return choices[0]
    return text
}

// Whether `defaultRoute` keeps unmatched traffic on the main connection; an
// unset one is the default, which does.
function _isMainRoute(defaultRoute) {
    var route = (defaultRoute === undefined || defaultRoute === null) ? "" : String(defaultRoute)
    return route === "" || route === "prefer-primary"
}

// The leak-protection levels offered under `defaultRoute`, weakest first.
// "Routed sites" only means something while unmatched traffic stays on the
// main connection; under the additional one it would be "Everything".
function leakProtectionChoices(defaultRoute) {
    var main = _isMainRoute(defaultRoute)
    return LEAK_PROTECTION_LEVELS.filter(function (level) { return level !== "sites" || main })
}

// `current` as a level `defaultRoute` offers: "Routed sites" under the
// additional connection becomes "Everything", never weaker; an unknown value
// reads as off. Twin of `route_policy::coerce_leak_protection`.
function coerceLeakProtection(defaultRoute, current) {
    if (current === "sites") return _isMainRoute(defaultRoute) ? "sites" : "everything"
    if (current === "everything") return "everything"
    return "off"
}

// The levels a first save offers under `defaultRoute` when the administrator
// set `floor` at install time: none weaker than it. Twin of
// `route_policy::leak_protection_choices_at_least`.
function leakProtectionChoicesAtLeast(defaultRoute, floor) {
    var least = LEAK_PROTECTION_LEVELS.indexOf(coerceLeakProtection(defaultRoute, floor))
    return leakProtectionChoices(defaultRoute).filter(function (level) {
        return LEAK_PROTECTION_LEVELS.indexOf(level) >= least
    })
}

// `level` raised to `floor`, both as `defaultRoute` offers them. Twin of
// `route_policy::raise_leak_protection`.
function raiseLeakProtection(defaultRoute, level, floor) {
    var held = coerceLeakProtection(defaultRoute, level)
    var least = coerceLeakProtection(defaultRoute, floor)
    return LEAK_PROTECTION_LEVELS.indexOf(least) > LEAK_PROTECTION_LEVELS.indexOf(held)
        ? least : held
}

// The country whose rule set the first-run setup offers first, lowercase
// ("ru"), or "" when nothing names one. `region` (what the system is set to)
// outranks the language: an English system set to Russia is in Russia. Twin of
// `first_run::first_run_country`.
function firstRunCountry(region, locales) {
    function normalized(tag) {
        var t = String(tag || "").split(/[.@]/)[0].trim().toLowerCase().replace(/_/g, "-")
        return (t === "" || t === "c" || t === "posix") ? "" : t
    }
    function isCountry(part) { return /^[a-z]{2}$/.test(part) }
    function territoryOf(t) {
        var parts = t.split("-")
        for (var i = 1; i < parts.length; i += 1)
            if (isCountry(parts[i])) return parts[i]
        return ""
    }
    var r = normalized(region)
    if (r !== "") {
        if (isCountry(r)) return r
        var rt = territoryOf(r)
        if (rt !== "") return rt
    }
    var list = locales || []
    if (list.length === 0) return ""
    var l = normalized(list[0])
    if (l === "") return ""
    return territoryOf(l) || l.split("-")[0]
}

// Whether Finish may apply a chosen starting set. Twin of
// `first_run::first_run_finish_state`.
function firstRunFinishState(requiresSecondary, secondaryAssigned, secondaryAvailable) {
    if (!requiresSecondary) return "ready"
    if (!secondaryAssigned) return "secondary-not-chosen"
    return secondaryAvailable ? "ready" : "secondary-unavailable"
}

// Twin of routing_readiness::fake_ip_advice. This warns about a possible
// limitation; it never claims that any particular connection used a route.
function fakeIpAdvice(secondaryBound, secondaryRuleCount, supported, desired, running) {
    if (secondaryBound !== true) return "none"
    if (typeof secondaryRuleCount !== "number" || !isFinite(secondaryRuleCount)
            || secondaryRuleCount < 0 || secondaryRuleCount > 4294967295
            || Math.floor(secondaryRuleCount) !== secondaryRuleCount) return "unknown"
    if (secondaryRuleCount === 0) return "none"
    if (supported === false) return "unsupported"
    if (supported !== true || typeof desired !== "boolean") return "unknown"
    if (desired === false) return "consider"
    if (running === false) return "not-running"
    if (running === true) return "none"
    return "unknown"
}

// Service health and the calling user's routing readiness are separate facts.
function routingReadiness(serviceHealthy, primaryBound, primaryStatus,
                          secondaryRequired, secondaryBound, secondaryStatus,
                          activeRuleCount, secondaryRuleCount) {
    function roleState(bound, status) {
        if (!bound) return "not-chosen"
        if (String(status || "") === "ok") return "ready"
        if (String(status || "") === "") return "unknown"
        return "not-ready"
    }
    var primary = roleState(primaryBound === true, primaryStatus)
    var secondary = secondaryRequired === true
        ? roleState(secondaryBound === true, secondaryStatus)
        : "not-required"
    var routing = primary === "ready"
            && (secondary === "ready" || secondary === "not-required")
        ? "ready"
        : (primary === "unknown" || secondary === "unknown" ? "unknown" : "limited")
    var affected = routing === "ready" ? 0
        : (primary !== "ready" ? activeRuleCount : secondaryRuleCount)
    if (affected === undefined || affected === null) affected = null
    else affected = Math.max(0, Math.floor(Number(affected) || 0))
    return {
        service: serviceHealthy === true ? "healthy" : "unhealthy",
        routing: routing,
        primary: primary,
        secondary: secondary,
        affectedAssignments: affected
    }
}

// The row a first-run pick for `role` commits when the window closes, -1 for
// none. `pickKey` is the picked adapter's id (its name when it has none), so a
// list rebuilt since still finds it. Availability is not asked: a VPN adapter
// is down until its client connects, and choosing it then is the usual case.
// Nothing is committed over a role already held or onto an adapter holding
// the other one.
function firstRunPickToCommit(rows, role, pickKey) {
    var key = String(pickKey || "")
    var list = rows || []
    if (key === "") return -1
    var found = -1
    for (var i = 0; i < list.length; i += 1) {
        var row = list[i] || {}
        if (String(row.selectedRole || "") === role) return -1
        var id = String(row.persistentId || "")
        if (found < 0 && (id !== "" ? id : String(row.name || "")) === key) found = i
    }
    if (found < 0 || adapterHeldOtherRole(list[found], role) !== "") return -1
    return found
}

// The protection a user already set up holds, as the first-run setup starts
// from it: `{level, doh}`, null while the service holds no policy for them (a
// new user starts from the offer). Twin of
// `route_policy::first_run_held_protection`.
function firstRunHeldProtection(policySaved, defaultRoute, leakProtection, dohAuto, dohEnabled) {
    if (policySaved !== true) return null
    return {
        level: coerceLeakProtection(defaultRoute, leakProtection),
        doh: dohAuto === true || dohEnabled === true
    }
}

// What the first-run setup writes when it ends: `{protection, stability,
// fakeIp}`. A user already set up keeps what the service holds unless a
// choice changed. Twin of `route_policy::first_run_writes`.
function firstRunWrites(held, level, doh, stabilityTouched, fakeIpTouched) {
    var same = !!held && held.level === level && held.doh === (doh === true)
    var fakeIp = !held || fakeIpTouched === true
    return {
        protection: !same,
        stability: fakeIp || stabilityTouched === true,
        fakeIp: fakeIp
    }
}

// What moving leak protection from `current` to `next` (both settled against
// the default route) must be confirmed for: "holds-now" (Everything while the
// additional connection is not available), "unroutable" (switched on over an
// additional adapter with no way out) or "". `secondaryRow` is the bound
// additional adapter's mapped row, null when none. Twin of
// `route_policy::leak_protection_confirm`.
function leakProtectionConfirmSlug(current, next, secondaryRow) {
    if (next === current || next === "off") return ""
    var up = !!secondaryRow && String(secondaryRow.availability || "") === "available"
    if (next === "everything" && !up) return "holds-now"
    if (current === "off" && !!secondaryRow
            && unroutableInterfaceReasonSlug(secondaryRow) !== "") return "unroutable"
    return ""
}

// What moving the default route to `nextRoute` must be confirmed for while
// `level` is in force: the write raises "Routed sites" to "Everything" under
// the additional connection. Twin of `route_policy::default_route_change_confirm`.
function defaultRouteChangeConfirmSlug(level, nextRoute, secondaryRow) {
    return leakProtectionConfirmSlug(level, coerceLeakProtection(nextRoute, level), secondaryRow)
}

// Whether `level` holds the internet the moment it applies: "Everything"
// while the additional connection is not available. Twin of
// `route_policy::leak_protection_holds_now`.
function leakProtectionHoldsNow(level, secondaryRow) {
    return leakProtectionConfirmSlug("off", level, secondaryRow) === "holds-now"
}

// Whether moving the additional role from `beforeRow` to `afterRow` (null:
// unbound) is what makes `level` hold the internet. Twin of
// `route_policy::secondary_change_holds_now`.
function secondaryChangeHoldsNow(level, beforeRow, afterRow) {
    return leakProtectionHoldsNow(level, afterRow) && !leakProtectionHoldsNow(level, beforeRow)
}

// Brings `req`'s leak protection in line with its own default route, so a
// write that changes either never carries a pair the service refuses.
// Returns `req`.
function settleLeakProtection(req) {
    req["leak-protection"] = coerceLeakProtection(
        routePolicyCoerce("mode", req["mode"]),
        routePolicyCoerce("leak-protection", req["leak-protection"]))
    return req
}

// Whether the protocol box `bit` must stay ticked: it is the last one that
// blocks something (the stored "other" bit has no box and blocks nothing), and
// the service refuses a selection that blocks nothing. Leak protection is switched off by its own toggle, not
// by unticking every protocol.
function killSwitchProtocolLocked(mask, bit) {
    var m = routePolicyCoerce("kill-switch-protocols", mask) & KILL_SWITCH_PROTOCOLS_ENFORCED
    return (m & bit) !== 0 && (m & ~bit) === 0
}

// Whether one blocking protocol is left, i.e. its box is locked.
function killSwitchProtocolsAtLastOne(mask) {
    var m = routePolicyCoerce("kill-switch-protocols", mask) & KILL_SWITCH_PROTOCOLS_ENFORCED
    return m !== 0 && (m & (m - 1)) === 0
}

// Effective CURRENT value of one route-policy key from a snapshot (or from any
// map with the same wire keys -- a parked-intent bucket, the display mirror).
// `undefined` for a key this build does not know, which callers use as "not a
// route-policy field".
function routePolicyEffective(cur, key) {
    if (ROUTE_POLICY_FIELD_DEFAULTS[key] === undefined) return undefined
    return routePolicyCoerce(key, (cur || {})[key])
}

// Build the FULL `route.policy.update` request from a policy snapshot.
// Callers overlay only the keys they are changing.
//
// Two passes, and the order matters:
//   1. copy everything the service just reported (minus the snapshot-only
//      keys), so a contract field this GUI build has never heard of still
//      rides back unchanged instead of being reset to a serde default;
//   2. normalise and fill every DECLARED field from the table above, so an
//      empty or older snapshot cannot let a serde default win either.
// `modeFallback` is the local `routeBehaviorMode` preference mirror -- the one
// field with a GUI-side fallback to consult before the contract default.
function buildFullRoutePolicyReq(cur, modeFallback) {
    cur = cur || {}
    var req = {}
    var key
    for (key in cur) {
        if (ROUTE_POLICY_SNAPSHOT_ONLY_KEYS.indexOf(key) >= 0) continue
        var value = cur[key]
        if (value === undefined || value === null) continue
        req[key] = value
    }
    if (!req["mode"]) req["mode"] = String(modeFallback || "")
    for (key in ROUTE_POLICY_FIELD_DEFAULTS) req[key] = routePolicyCoerce(key, req[key])
    settleLeakProtection(req)
    // The writer always claims the binding as user-assigned; `recovery` /
    // `migrated-from-preferences` are service- and migration-owned values that
    // must never be echoed back from a snapshot.
    req["binding-source"] = "user-assigned"
    return req
}

// The fields `req` changes against the full request `base` built from the
// same snapshot: what an `apply-only` write names, so a concurrent write from
// the tray or the window is not reverted by one that merely restated it.
// `binding-source` is the write's provenance, sent with every write.
function routePolicyChangedKeys(base, req) {
    var keys = {}
    var key
    for (key in base) keys[key] = true
    for (key in req) keys[key] = true
    var changed = []
    for (key in keys) {
        if (key === "binding-source" || key === "apply-only") continue
        if (JSON.stringify(base[key]) !== JSON.stringify(req[key])) changed.push(key)
    }
    changed.sort()
    return changed
}

// ---- restoring the user's settings to a service that lost them ----

// Whether a write's `origin` is the user's own decision, the only kind
// recorded as their intent: a gesture ("user:<where>") or the changes they
// made while the service was stopped, applied on their answer. A resync, a
// heal, a re-seed or a replay restates what the app holds.
function isUserWriteOrigin(origin) {
    var text = String(origin || "")
    return text.indexOf("user:") === 0 || text === "offline-pending-apply"
}

// The two adapter-binding slots of the route policy.
var ROUTE_BINDING_KEYS = ["primary", "secondary"]

// The leak-protection settings of an earlier build, folded into one choice.
var _RETIRED_GUARD_KEYS = ["kill-switch-enabled", "kill-switch-fail-closed",
    "kill-switch-block-all", "mode-a-coverage-strategy"]

// What the retired settings of `intent` meant, mapped as the service's own
// migration maps its rows; "" when the record holds none of them.
function _retiredLevel(mine) {
    if (mine["mode"] === "strict-secondary-fail-closed") return "everything"
    var any = false
    for (var i = 0; i < _RETIRED_GUARD_KEYS.length; i += 1) {
        if (mine.hasOwnProperty(_RETIRED_GUARD_KEYS[i])) any = true
    }
    if (!any) return ""
    if (mine["kill-switch-enabled"] !== true || mine["kill-switch-fail-closed"] === false) return "off"
    var mode = (typeof mine["mode"] === "string" && mine["mode"] !== "")
        ? mine["mode"] : "prefer-primary"
    if (mine["kill-switch-block-all"] === true
            || mine["mode-a-coverage-strategy"] === "fail-closed-unknown"
            || mode !== "prefer-primary") return "everything"
    return "sites"
}

// `intent` in this build's keys. A record kept before leak protection was one
// choice still restores what it protected: the strict mode becomes the
// additional default route with everything, the old guard its level. A level
// the record holds was written by this build, after them, and stands. Twin of
// `restore::upgrade_record`.
function routePolicyIntentUpgrade(intent) {
    var mine = intent || {}
    var level = _retiredLevel(mine)
    var next = {}
    for (var key in mine) {
        if (_RETIRED_GUARD_KEYS.indexOf(key) >= 0 || key === "block-secondary-when-unavailable")
            continue
        next[key] = mine[key]
    }
    if (next["mode"] === "strict-secondary-fail-closed")
        next["mode"] = "prefer-secondary-when-available"
    if (level !== "" && !next.hasOwnProperty("leak-protection")) next["leak-protection"] = level
    return next
}

// The route-policy record after a write the service confirmed: every key the
// write named takes the request's value; a key the request leaves out or sets
// to null (an unbinding) is dropped.
function routePolicyIntentAfterWrite(intent, req, keys) {
    var next = routePolicyIntentUpgrade(intent)
    var list = keys || []
    for (var i = 0; i < list.length; i += 1) {
        var k = String(list[i])
        var value = (req || {})[k]
        if (value === undefined || value === null) delete next[k]
        else next[k] = value
    }
    return next
}

function _bindingId(binding) {
    if (!binding || typeof binding !== "object") return ""
    var id = binding["stable-id"]
    return typeof id === "string" ? id : ""
}

// Whether the service's slot holds adapter `id`, under its current id or one
// it re-matched from.
function _bindingHolds(slot, id) {
    if (!slot || typeof slot !== "object" || Array.isArray(slot)) return false
    if (_bindingId(slot) === id) return true
    var known = slot["known-stable-ids"]
    if (!Array.isArray(known)) return false
    for (var i = 0; i < known.length; i += 1) {
        if (known[i] === id) return true
    }
    return false
}

// The recorded route-policy keys the service holds otherwise, sorted. Values
// compare as the wire reads them; a binding compares by adapter id; a key this
// build has no field for is not compared.
function routePolicyIntentDivergence(intent, service) {
    intent = routePolicyIntentUpgrade(intent)
    var out = []
    var cur = service || {}
    for (var key in (intent || {})) {
        var mine = intent[key]
        if (ROUTE_BINDING_KEYS.indexOf(key) >= 0) {
            var id = _bindingId(mine)
            if (id !== "" && !_bindingHolds(cur[key], id)) out.push(key)
            continue
        }
        if (ROUTE_POLICY_FIELD_DEFAULTS[key] === undefined) continue
        // A default route the service no longer accepts is not a setting to restore.
        if (key === "mode" && DEFAULT_ROUTES.indexOf(routePolicyCoerce(key, mine)) < 0) continue
        if (_asServiceReads(key, mine, cur) !== routePolicyEffective(cur, key)) out.push(key)
    }
    out.sort()
    return out
}

// The recorded value as the service's default route offers it: "Routed sites"
// under the additional connection is "Everything" there.
function _asServiceReads(key, mine, service) {
    var value = routePolicyCoerce(key, mine)
    if (key !== "leak-protection") return value
    return coerceLeakProtection(routePolicyEffective(service, "mode"), value)
}

// The protective settings. After the service lost them they come back without
// asking, and only ever made stronger that way: a damaged or stale record can
// never be what weakens protection. Twin of `restore::PROTECTIVE_KEYS`.
var ROUTE_POLICY_PROTECTIVE_KEYS = [
    "doh-lockdown-enabled",
    "kill-switch-strict-shared-ips",
    "leak-protection"
]

// The value that brings `key` back to what the record holds, when that is
// stronger than what the service holds; undefined otherwise. Leak protection
// is read under the service's default route, which the restore does not change.
function _protectionStrengthened(key, mine, service) {
    if (key !== "leak-protection") {
        return (routePolicyCoerce(key, mine) === true
                && routePolicyEffective(service, key) === false) ? true : undefined
    }
    var mode = routePolicyEffective(service, "mode")
    var wanted = coerceLeakProtection(mode, routePolicyCoerce(key, mine))
    var held = coerceLeakProtection(mode, routePolicyEffective(service, key))
    // With no additional adapter bound "Everything" closes the internet: that
    // goes only on the user's answer, offered with the binding.
    if (wanted === "everything" && _bindingId(service["secondary"]) === "") return undefined
    return LEAK_PROTECTION_LEVELS.indexOf(wanted) > LEAK_PROTECTION_LEVELS.indexOf(held)
        ? wanted : undefined
}

// `[key, value]` for each protective key the record holds stronger.
function _protectionValues(intent, service) {
    var mine = routePolicyIntentUpgrade(intent)
    var out = []
    for (var i = 0; i < ROUTE_POLICY_PROTECTIVE_KEYS.length; i += 1) {
        var key = ROUTE_POLICY_PROTECTIVE_KEYS[i]
        if (mine[key] === undefined) continue
        var value = _protectionStrengthened(key, mine[key], service || {})
        if (value !== undefined) out.push([key, value])
    }
    return out
}

// The protective keys the record holds stronger than the service, sorted.
function routePolicyProtectionToRestore(intent, service) {
    return _protectionValues(intent, service).map(function (pair) { return pair[0] })
}

// The one apply-only write that brings them back, over the service's row;
// null when the service holds nothing weaker than the record.
function routePolicyProtectionRestore(intent, service) {
    var values = _protectionValues(intent, service)
    if (values.length === 0) return null
    var request = buildFullRoutePolicyReq(service || {}, "")
    var keys = []
    for (var i = 0; i < values.length; i += 1) {
        request[values[i][0]] = values[i][1]
        keys.push(values[i][0])
    }
    request["apply-only"] = keys
    return request
}

// "Restore my settings": the diverging keys as one apply-only write over the
// service's row, `{ request, keys, missing }`. Protection the record holds on
// is not offered: `routePolicyProtectionRestore` has sent it. A binding goes only when its
// adapter is on the machine now (`presentIds`); otherwise it is listed in
// `missing` as `{ role, name }` and left out. `request` is null when nothing
// can be restored.
function routePolicyRestorePlan(intent, service, presentIds) {
    intent = routePolicyIntentUpgrade(intent)
    var request = buildFullRoutePolicyReq(service || {}, "")
    var plan = { request: null, keys: [], missing: [] }
    var present = presentIds || []
    var diverging = routePolicyIntentDivergence(intent, service)
    var automatic = routePolicyProtectionToRestore(intent, service)
    for (var i = 0; i < diverging.length; i += 1) {
        var key = diverging[i]
        if (automatic.indexOf(key) >= 0) continue
        var mine = intent[key]
        if (ROUTE_BINDING_KEYS.indexOf(key) >= 0) {
            var id = _bindingId(mine)
            var name = (typeof mine["display-name"] === "string" && mine["display-name"] !== "")
                ? mine["display-name"] : id
            if (present.indexOf(id) < 0) {
                plan.missing.push({ role: key, name: name })
                continue
            }
            request[key] = {
                "stable-id": id,
                "display-name": name,
                "user-confirmed": mine["user-confirmed"] === true
            }
        } else {
            request[key] = routePolicyCoerce(key, mine)
        }
        plan.keys.push(key)
    }
    if (plan.keys.length > 0) {
        // A restored default route may not offer the level the row holds; the
        // level it moves to is then part of the write.
        var held = request["leak-protection"]
        settleLeakProtection(request)
        if (request["leak-protection"] !== held && plan.keys.indexOf("leak-protection") < 0) {
            plan.keys.push("leak-protection")
            plan.keys.sort()
        }
        request["apply-only"] = plan.keys.slice()
        plan.request = request
    }
    return plan
}

// The stable ids of the adapters a `snapshot.initial.get` answer lists: the
// adapter entries and the presented rows, each id once.
function presentAdapterIds(snapshot) {
    var adapters = (snapshot || {}).adapters || {}
    var ids = []
    var lists = [adapters.adapters, adapters.rows]
    for (var l = 0; l < lists.length; l += 1) {
        var list = Array.isArray(lists[l]) ? lists[l] : []
        for (var i = 0; i < list.length; i += 1) {
            var id = list[i] ? list[i]["persistent-id"] : undefined
            if (typeof id === "string" && id !== "" && ids.indexOf(id) < 0) ids.push(id)
        }
    }
    return ids
}

// JSON text with object keys sorted, so two equal values compare equal
// whatever order their keys arrived in.
function _canonicalJson(value) {
    if (Array.isArray(value)) {
        var items = []
        for (var i = 0; i < value.length; i += 1) items.push(_canonicalJson(value[i]))
        return "[" + items.join(",") + "]"
    }
    if (value && typeof value === "object") {
        var keys = Object.keys(value).sort()
        var parts = []
        for (var k = 0; k < keys.length; k += 1)
            parts.push(JSON.stringify(keys[k]) + ":" + _canonicalJson(value[keys[k]]))
        return "{" + parts.join(",") + "}"
    }
    return JSON.stringify(value === undefined ? null : value)
}

// The `block-notices.mutes.set` requests that bring back recorded mutes the
// service does not hold, in the recorded order. A mute whose deadline has
// passed is not brought back.
function noticeMutesToRestore(intentMutes, serviceMutes, nowMs) {
    if (!Array.isArray(intentMutes)) return []
    var held = []
    var service = Array.isArray(serviceMutes) ? serviceMutes : []
    for (var s = 0; s < service.length; s += 1) {
        var m = service[s]
        if (m && m.scope !== undefined) held.push(_canonicalJson(m.scope))
    }
    var out = []
    for (var i = 0; i < intentMutes.length; i += 1) {
        var mute = intentMutes[i]
        var scope = mute ? mute.scope : undefined
        if (!scope || typeof scope !== "object" || Array.isArray(scope)) continue
        if (held.indexOf(_canonicalJson(scope)) >= 0) continue
        var until = mute["until-unix-ms"]
        var deadline = until ? Number(until) : 0
        if (deadline > 0 && deadline <= nowMs) continue
        var req = { "scope": scope }
        if (until) req["until-unix-ms"] = until
        out.push(req)
    }
    return out
}

// ---- adapter bindings: the service's view against the app's own ----

// The two slots the app and the service each store, and the prefs keys that
// hold them here. One declaration so the seed, the disagreement report and the
// "take the service's side" answer cannot drift apart.
var ROUTE_BINDING_SLOTS = [
    { role: "primary", id: "selectedPrimaryInterfaceId",
      name: "selectedPrimaryInterfaceName", confirmed: "primaryRoleUserConfirmed" },
    { role: "secondary", id: "selectedSecondaryInterfaceId",
      name: "selectedSecondaryInterfaceName", confirmed: "secondaryRoleUserConfirmed" }
]

// One slot of a policy snapshot as `{ id, name, confirmed }`, or `null` when
// the service holds nothing there.
function routeBindingFromSnapshot(cur, role) {
    var b = (cur || {})[role]
    if (!b || typeof b !== "object") return null
    var id = String(b["stable-id"] || "")
    var name = String(b["display-name"] || "")
    if (id === "" && name === "") return null
    var known = b["known-stable-ids"]
    return {
        id: id !== "" ? id : name,
        name: name !== "" ? name : id,
        confirmed: b["user-confirmed"] === true,
        knownIds: Array.isArray(known) ? known.map(String) : []
    }
}

// The service re-matched a reinstalled adapter and still lists the app's id
// among the binding's earlier ones: the app holds a stale copy of the SAME
// choice, not a different one, so it follows without asking.
function routeBindingIsHealOf(myId, theirs) {
    if (myId === "" || theirs === null) return false
    var mine = myId.toLowerCase()
    if (mine === theirs.id.toLowerCase()) return false
    for (var i = 0; i < theirs.knownIds.length; i++)
        if (theirs.knownIds[i].toLowerCase() === mine) return true
    return false
}

// Prefs patch that adopts every slot the service healed from the app's id;
// empty when there is nothing to follow.
function routeBindingHealPatch(prefs, cur) {
    var p = prefs || {}
    var patch = {}
    for (var i = 0; i < ROUTE_BINDING_SLOTS.length; i++) {
        var slot = ROUTE_BINDING_SLOTS[i]
        var theirs = routeBindingFromSnapshot(cur, slot.role)
        if (!routeBindingIsHealOf(String(p[slot.id] || ""), theirs)) continue
        patch[slot.id] = theirs.id
        patch[slot.name] = theirs.name
    }
    return patch
}

// What to do with the binding the service reports, given what the app holds.
// The service is the one that enforces, so its answer fills a slot the app has
// none for -- but a slot the user picked is NEVER overwritten from a snapshot,
// because only the user knows which of the two is the stale one. A slot that
// disagrees is reported instead.
//
// Returns `{ patch, divergence }`: `patch` is a prefs patch to apply as-is
// (empty = nothing to seed), `divergence` is `{ role, mine, service }` rows for
// the banner that asks.
function routeBindingSeedPlan(prefs, cur) {
    var p = prefs || {}
    var patch = {}
    var divergence = []
    var firstSeed = false
    for (var i = 0; i < ROUTE_BINDING_SLOTS.length; i++) {
        var slot = ROUTE_BINDING_SLOTS[i]
        var theirs = routeBindingFromSnapshot(cur, slot.role)
        if (theirs === null) continue
        var myId = String(p[slot.id] || "")
        var myName = String(p[slot.name] || "")
        if (myId === "" && myName === "") {
            patch[slot.id] = theirs.id
            patch[slot.name] = theirs.name
            patch[slot.confirmed] = theirs.confirmed
            firstSeed = true
            continue
        }
        if (myId !== "" && myId === theirs.id) {
            // Same adapter, fresher label: the service caches the display name
            // at write time and an adapter can be renamed between runs.
            if (theirs.name !== myName) patch[slot.name] = theirs.name
            continue
        }
        if (routeBindingIsHealOf(myId, theirs)) {
            patch[slot.id] = theirs.id
            patch[slot.name] = theirs.name
            continue
        }
        divergence.push({
            role: slot.role,
            mine: myName !== "" ? myName : myId,
            service: theirs.name
        })
    }
    // The behaviour mode rides along with a FIRST seed only. Prefs always carry
    // a mode, so comparing it would report a disagreement on every start where
    // the user simply never touched the setting.
    if (firstSeed) {
        var mode = String((cur || {})["mode"] || "")
        if (mode !== "") patch.routeBehaviorMode = mode
    }
    return { patch: patch, divergence: divergence }
}

// The user answered a disagreement with "keep what the service applies": every
// slot the snapshot holds replaces the app's own. The opposite answer needs no
// patch -- it pushes what prefs already say.
function routeBindingAdoptPatch(cur) {
    var patch = {}
    for (var i = 0; i < ROUTE_BINDING_SLOTS.length; i++) {
        var slot = ROUTE_BINDING_SLOTS[i]
        var theirs = routeBindingFromSnapshot(cur, slot.role)
        if (theirs === null) continue
        patch[slot.id] = theirs.id
        patch[slot.name] = theirs.name
        patch[slot.confirmed] = theirs.confirmed
    }
    var mode = String((cur || {})["mode"] || "")
    if (mode !== "") patch.routeBehaviorMode = mode
    return patch
}

// ---- auto-rule suggestion grouping (domain = eTLD+1) ----
//
// Not a full Public Suffix List -- a compact table of the two-label suffixes
// that actually show up under the countries this project ships presets for
// (plus the handful of global ones a user is likely to see), so "naive last
// two labels" doesn't turn `example.co.uk` into a bogus "co.uk" group.
// Unknown two-label endings fall through to the naive rule, which is correct
// for the overwhelming majority of hostnames.
var AUTO_RULE_MULTI_LABEL_SUFFIXES = {
    "co.uk": 1, "org.uk": 1, "me.uk": 1, "ltd.uk": 1, "plc.uk": 1, "net.uk": 1, "sch.uk": 1, "ac.uk": 1, "gov.uk": 1,
    "com.au": 1, "net.au": 1, "org.au": 1, "edu.au": 1, "gov.au": 1, "id.au": 1,
    "co.nz": 1, "net.nz": 1, "org.nz": 1, "govt.nz": 1,
    "co.jp": 1, "or.jp": 1, "ne.jp": 1, "ac.jp": 1, "go.jp": 1,
    "co.kr": 1, "or.kr": 1, "ne.kr": 1, "go.kr": 1,
    "com.cn": 1, "net.cn": 1, "org.cn": 1, "gov.cn": 1, "edu.cn": 1,
    "com.br": 1, "net.br": 1, "org.br": 1, "gov.br": 1,
    "com.mx": 1, "org.mx": 1, "gob.mx": 1,
    "com.ar": 1, "net.ar": 1, "org.ar": 1, "gob.ar": 1,
    "co.in": 1, "net.in": 1, "org.in": 1, "gov.in": 1, "firm.in": 1, "gen.in": 1, "ind.in": 1, "ac.in": 1, "edu.in": 1, "res.in": 1,
    "co.za": 1, "org.za": 1, "net.za": 1, "gov.za": 1,
    "com.tr": 1, "org.tr": 1, "net.tr": 1, "gov.tr": 1, "edu.tr": 1,
    "co.il": 1, "org.il": 1, "net.il": 1, "gov.il": 1,
    "com.sg": 1, "net.sg": 1, "org.sg": 1, "gov.sg": 1,
    "com.hk": 1, "org.hk": 1, "net.hk": 1, "gov.hk": 1,
    "com.tw": 1, "org.tw": 1, "net.tw": 1, "gov.tw": 1,
    "com.my": 1, "net.my": 1, "org.my": 1, "gov.my": 1,
    "com.ua": 1, "net.ua": 1, "org.ua": 1, "gov.ua": 1,
    "net.ru": 1, "org.ru": 1, "com.ru": 1, "pp.ru": 1, "msk.ru": 1, "spb.ru": 1,
    "co.ae": 1, "net.ae": 1, "org.ae": 1, "gov.ae": 1, "sch.ae": 1, "ac.ae": 1,
    "com.bh": 1, "net.bh": 1, "org.bh": 1, "gov.bh": 1,
    "com.eg": 1, "net.eg": 1, "org.eg": 1, "gov.eg": 1, "edu.eg": 1, "sci.eg": 1,
    "co.id": 1, "net.id": 1, "or.id": 1, "web.id": 1, "my.id": 1, "biz.id": 1, "ac.id": 1, "sch.id": 1, "go.id": 1,
    "co.ir": 1, "net.ir": 1, "org.ir": 1, "gov.ir": 1, "sch.ir": 1, "ac.ir": 1,
    "com.kw": 1, "net.kw": 1, "org.kw": 1, "edu.kw": 1, "gov.kw": 1,
    "org.kz": 1, "edu.kz": 1, "net.kz": 1, "gov.kz": 1, "mil.kz": 1, "com.kz": 1,
    "co.om": 1, "com.om": 1, "net.om": 1, "org.om": 1, "edu.om": 1, "gov.om": 1,
    "com.qa": 1, "net.qa": 1, "org.qa": 1, "edu.qa": 1, "gov.qa": 1,
    "com.sa": 1, "net.sa": 1, "org.sa": 1, "gov.sa": 1, "med.sa": 1, "pub.sa": 1, "edu.sa": 1, "sch.sa": 1,
    "com.vn": 1, "net.vn": 1, "org.vn": 1, "gov.vn": 1, "edu.vn": 1
}

// Registrable domain (eTLD+1) for a hostname -- the group key suggestion rows
// collapse onto. An IPv4-shaped host or one with 2 labels or fewer is
// returned unchanged (it already IS its own group).
function registrableDomain(hostname) {
    var host = String(hostname || "").toLowerCase().replace(/\.$/, "")
    if (host === "" || /^\d+\.\d+\.\d+\.\d+$/.test(host)) return host
    var labels = host.split(".")
    if (labels.length <= 2) return host
    var lastTwo = labels[labels.length - 2] + "." + labels[labels.length - 1]
    if (labels.length >= 3 && AUTO_RULE_MULTI_LABEL_SUFFIXES[lastTwo]) {
        return labels[labels.length - 3] + "." + lastTwo
    }
    return lastTwo
}

// Sections this build does not apply, merged per name for the rewrite of a
// rules file: a section written twice keeps both copies in file order.
// `blocks` are `{ "section-name", "raw-text" }`; the answer is name -> text.
function mergePassthroughBlocks(blocks) {
    var sections = {}
    var list = _isList(blocks) ? blocks : []
    for (var i = 0; i < list.length; i += 1) {
        var block = list[i] || {}
        var name = String(block["section-name"] || "")
        if (name === "") continue
        var held = sections.hasOwnProperty(name) ? sections[name] : ""
        if (held !== "" && held.charAt(held.length - 1) !== "\n") held += "\n"
        sections[name] = held + String(block["raw-text"] || "")
    }
    return sections
}

// Is this domain value itself a public suffix -- a registry under which
// unrelated organisations hold their own names (`co.uk`, `com.br`, and every
// bare TLD)? A suffix rule over one of those routes strangers, not a service,
// which is what the `zone` rule type is for.
function isPublicSuffixValue(value) {
    var host = String(value || "").toLowerCase().replace(/^\*\./, "").replace(/\.$/, "")
    if (host === "" || /^\d+\.\d+\.\d+\.\d+$/.test(host)) return false
    var labels = host.split(".")
    if (labels.length === 1) return true
    return labels.length === 2 && !!AUTO_RULE_MULTI_LABEL_SUFFIXES[host]
}

// Every site relying on a suggestion row. The service puts the signing
// anchor first; a peer that predates the `consumers` field sends nothing, so
// the anchor alone stands in for the list. Shared by the pending and the
// dismissed shape -- both carry `anchor`, only pending carries `consumers`.
function autoRuleRowConsumers(row) {
    var list = row.consumers || row["consumers"] || []
    if (list.length > 0) return list
    var anchor = String(row.anchor || "")
    if (anchor === "") return []
    return [{ "hostname": anchor, "route": String(row.route || "") }]
}

// Whose name the offer is, as three states. The service omits the field when
// the offer has no anchor site to be third-party TO, and collapsing that to
// `false` is what made an ad host read as one of the site's own names.
// `undefined` -- the question was not posed.
function autoRuleRowThirdParty(row) {
    var raw = row["third-party"] !== undefined ? row["third-party"] : row.thirdParty
    if (raw === undefined || raw === null) return undefined
    return raw === true
}

// Merge `autorules.candidates.list` + `autorules.dismissed.list` rows into
// domain groups, one pass over each input array. Computed ONCE by the caller
// (a property binding keyed on the two source arrays) and read as plain data
// by every delegate -- never re-run per row, which is what made the old
// per-subdomain rows quadratic to filter/sort as the list grew.
//
// A rule of "domain + *.domain" acts on the whole group, so selection and
// bulk actions key on the DOMAIN, not on individual candidate ids -- callers
// don't need an id->group lookup, just `group.pendingIds` / `.dismissedIds`.
/// Does the suggestions list show this offer without being asked to show more?
///
/// The service decides (`served-by-main-link`, the rule behind its counts);
/// every window reads that one mark — list, group caption, tray popup — so no
/// surface offers or counts a row another one hides. Takes a wire row or a
/// grouped host.
function autoRuleShownByDefault(row) {
    return !(row && (row["served-by-main-link"] === true || row.servedByMainLink === true))
}

/// The wire rows a window may offer unasked: what the tray popup chooses from.
function autoRuleRowsShownByDefault(rows) {
    return (rows || []).filter(function(row) { return !!row && autoRuleShownByDefault(row) })
}

/// The wire contract this window's code speaks; `IPC_CONTRACT_REVISION` in Rust.
var WIRE_CONTRACT_REVISION = 3

/// The contract-skew slug from `local.service-info`, `""` when there is none.
/// Twin of `nrr_client_logic::contract::skew`.
function contractSkew(info, own) {
    var i = info || {}
    if (Number(i["service-protocol"] || 0) <= 0) return ""
    if (Number(i["gui-contract"] || 0) !== own) return "client-older"
    var service = Number(i["service-contract"] || 0)
    if (service < own) return "service-older"
    if (service > own) return "client-older"
    return ""
}

/// Does an `auto-rule-candidates-changed` push raise a notice? Only one that
/// announces offers (a service without the flag sent nothing else), and never
/// over an empty inbox: a push that only moves the count updates the badges.
function autoRuleNoticeDue(event) {
    if (!event) return false
    if (event["announces"] === false) return false
    var count = Number(event["pending-count"] || 0)
    return count > 0
}

// ---- "A site does not open" ----

// Shared with nrr_shared::site_notice: short batches, per-site repeats.
var SITE_NOTICE_GAP_MS = 15 * 1000
var SAME_SITE_GAP_MS = SITE_NOTICE_GAP_MS

/// Is `stamp` at least `gap` behind `now`? None (null, undefined) is; a stamp
/// from the future is a clock that went back and must not silence the card.
function _siteNoticeLongAgo(stamp, now, gap) {
    if (stamp === null || stamp === undefined) return true
    var at = Number(stamp)
    return at > now || now - at >= gap
}

function siteNoticeDue(muted, lastAnyMs, siteShownMs, siteAnswered, nowMs) {
    return muted !== true
        && _siteNoticeLongAgo(lastAnyMs, nowMs, SITE_NOTICE_GAP_MS)
        && (siteAnswered === true || _siteNoticeLongAgo(siteShownMs, nowMs, SAME_SITE_GAP_MS))
}

/// For an offer about a site that does not open over the main route, what the
/// additional route was found to do: "confirmed", "unreachable" or
/// "unconfirmed"; "" for any other offer.
function siteOfferReach(signal, secondaryReach) {
    if (["main-link-blocked", "shared-address-reachability", "http-path-reachability"].indexOf(String(signal || "")) < 0) return ""
    if (secondaryReach === true) return "confirmed"
    if (secondaryReach === false) return "unreachable"
    return "unconfirmed"
}

/// `AUTO_RULE_SELF_SIGNED_SIGNALS`: offers a host or program made about itself.
var AUTO_RULE_SELF_SIGNED_SIGNALS = [
    "placeholder-answer", "main-link-blocked", "shared-address-reachability", "http-path-reachability", "app-main-link-blocked", "app-own-resolver"
]

/// Is this wire row an offer the host or program made about itself? A slug
/// this build does not know still reads as one when the row is its own anchor.
function autoRuleIsSelfSigned(row) {
    var r = row || {}
    if (AUTO_RULE_SELF_SIGNED_SIGNALS.indexOf(String(r.signal || "")) >= 0) return true
    var anchor = String(r.anchor || "")
    return anchor !== "" && anchor === String(r["proposed-match"] || "")
}

/// What one notice over these wire rows is about, which picks its heading: a
/// claim true of every row, or "assorted" when the rows disagree.
function autoRuleNoticeKind(rows) {
    var list = (rows || []).filter(function(r) { return !!r })
    if (list.length === 0) return "companions"
    var own = 0
    var blocked = 0
    var selfSigned = 0
    var shared = 0
    var http = 0
    for (var i = 0; i < list.length; i += 1) {
        var signal = String(list[i].signal || "")
        if (signal === "app-own-resolver") own += 1
        if (signal === "shared-address-reachability") shared += 1
        if (signal === "http-path-reachability") http += 1
        if (signal === "app-main-link-blocked") blocked += 1
        if (autoRuleIsSelfSigned(list[i])) selfSigned += 1
    }
    if (http > 0) return http === list.length ? "http-path" : "assorted"
    if (shared > 0) return shared === list.length ? "shared-address" : "assorted"
    if (own > 0) return own === list.length ? "programs-own-resolver" : "assorted"
    if (blocked > 0) return blocked === list.length ? "programs-blocked" : "mixed-blocked"
    return selfSigned === list.length ? "sites-blocked" : "companions"
}

/// Pending hosts a group card lists after the list's filters: its caption.
function countShownPendingAutoRuleHosts(group) {
    var n = 0
    var hosts = (group || {}).hosts || []
    for (var h = 0; h < hosts.length; h += 1) {
        if (hosts[h] && hosts[h].status === "pending") n += 1
    }
    return n
}

/// Split off the hosts the main route already serves.
///
/// The service withholds these from the tray and marks them here. They are not
/// wrong — they are just not work: the site pulling them reaches them without a
/// tunnel. Shown behind a toggle rather than dropped, so the answer to "why
/// isn't this host in the list" is visible instead of absent.
///
/// A group whose hosts are ALL served disappears from the main list; a mixed
/// group keeps the hosts that still carry a question. The id lists shrink with
/// the hosts: the card's buttons act on what the card shows, never on a host
/// the user cannot see.
function filterAutoRuleGroupsServedByMainLink(groups, showServed) {
    if (showServed) return groups || []
    var out = []
    for (var i = 0; i < (groups || []).length; i += 1) {
        var g = groups[i]
        if (!g) continue
        var hosts = []
        var pendingIds = []
        var dismissedIds = []
        for (var h = 0; h < (g.hosts || []).length; h += 1) {
            var host = g.hosts[h]
            if (!host || !autoRuleShownByDefault(host)) continue
            hosts.push(host)
            if (host.status === "pending") pendingIds.push(host.id)
            else dismissedIds.push(host.id)
        }
        if (hosts.length === 0) continue
        var copy = Object.assign({}, g)
        copy.hosts = hosts
        copy.pendingIds = pendingIds
        copy.dismissedIds = dismissedIds
        out.push(copy)
    }
    return out
}

/// How many hosts the toggle above is hiding.
function countAutoRuleHostsServedByMainLink(groups) {
    var n = 0
    for (var i = 0; i < (groups || []).length; i += 1) {
        var hosts = (groups[i] || {}).hosts || []
        for (var h = 0; h < hosts.length; h += 1) {
            if (hosts[h] && !autoRuleShownByDefault(hosts[h])) n += 1
        }
    }
    return n
}

/// Split the merged suggestion groups by status.
///
/// The inbox is a list of things to answer; an address already answered with
/// "don't suggest again" is history, and mixing the two made a screen of ten
/// decisions look like a screen of forty. `showDismissed` false keeps only the
/// groups that still hold something pending, and hides the answered hosts
/// inside them.
function filterAutoRuleGroupsByStatus(groups, showDismissed) {
    if (showDismissed) return groups || []
    var out = []
    for (var i = 0; i < (groups || []).length; i += 1) {
        var g = groups[i]
        if (!g || (g.pendingIds || []).length === 0) continue
        var hosts = []
        for (var h = 0; h < (g.hosts || []).length; h += 1) {
            if (g.hosts[h] && g.hosts[h].status === "pending") hosts.push(g.hosts[h])
        }
        var copy = Object.assign({}, g)
        copy.hosts = hosts
        copy.dismissedIds = []
        out.push(copy)
    }
    return out
}

/// How many answered ("don't suggest again") hosts the merged groups hold.
function countDismissedAutoRuleHosts(groups) {
    var total = 0
    for (var i = 0; i < (groups || []).length; i += 1) {
        total += ((groups[i] || {}).dismissedIds || []).length
    }
    return total
}

function groupAutoRuleRows(candidates, dismissed) {
    var byDomain = {}
    var order = []

    function addLeaf(row, status) {
        var match = String(row["proposed-match"] || row.proposedMatch || "")
        if (match === "") return
        // A program is its own group: a file name has no registrable domain.
        var isApp = String(row["match-kind"] || row.matchKind || "") === "application"
        var domain = isApp ? match : registrableDomain(match)
        var group = byDomain[domain]
        if (!group) {
            group = { domain: domain, isApp: isApp, hosts: [], pendingIds: [], dismissedIds: [],
                consumersByHost: {}, latestMs: 0 }
            byDomain[domain] = group
            order.push(domain)
        }
        var id = String(status === "pending"
            ? (row.id || "")
            : (row["candidate-id"] || row.candidateId || ""))
        var consumers = autoRuleRowConsumers(row)
        var ts = status === "pending"
            ? (Number(row["consumers-changed-unix-ms"] || 0) || Number(row["first-seen-unix-ms"] || 0))
            : Number(row["dismissed-at-unix-ms"] || row.dismissedAtUnixMs || 0)
        group.hosts.push({
            id: id,
            status: status,
            match: match,
            matchKind: String(row["match-kind"] || row.matchKind || ""),
            anchor: String(row.anchor || ""),
            route: String(row.route || ""),
            consumers: consumers,
            affinity: Number(row.affinity || 0),
            observations: Number(row.observations || 0),
            signal: String(row.signal || ""),
            primaryBehavior: String(row["primary-behavior"] || row.primaryBehavior || ""),
            anchorRefusesMainLink: (row["anchor-refuses-main-link"] === true)
                || (row.anchorRefusesMainLink === true),
            servedByMainLink: !autoRuleShownByDefault(row),
            thirdParty: autoRuleRowThirdParty(row),
            observedMembers: (row["observed-members"] || row.observedMembers || []).map(String),
            timestampMs: ts,
            anyZoneSite: status === "pending"
                ? String(row["any-zone-site"] || row.anyZoneSite || "") : "",
            lessCertain: status === "pending"
                ? String(row["less-certain"] || row.lessCertain || "") : ""
        })
        if (status === "pending") group.pendingIds.push(id)
        else group.dismissedIds.push(id)
        if (ts > group.latestMs) group.latestMs = ts
        for (var c = 0; c < consumers.length; c += 1) {
            var h = String((consumers[c] || {}).hostname || "")
            if (h !== "") group.consumersByHost[h] = consumers[c]
        }
    }

    var i
    for (i = 0; i < (candidates || []).length; i += 1) addLeaf(candidates[i], "pending")
    for (i = 0; i < (dismissed || []).length; i += 1) addLeaf(dismissed[i], "dismissed")

    var groups = []
    for (i = 0; i < order.length; i += 1) {
        var g = byDomain[order[i]]
        var consumerList = []
        var keys = Object.keys(g.consumersByHost)
        for (var k = 0; k < keys.length; k += 1) consumerList.push(g.consumersByHost[keys[k]])
        groups.push({
            domain: g.domain,
            isApp: g.isApp === true,
            hosts: g.hosts,
            pendingIds: g.pendingIds,
            dismissedIds: g.dismissedIds,
            consumers: consumerList,
            latestMs: g.latestMs
        })
    }
    return groups
}

// The site a group's pending offers can be taken as, in every zone; "" when
// none of them names one.
function autoRuleGroupAnyZoneSite(group) {
    var hosts = (group && group.hosts) || []
    for (var i = 0; i < hosts.length; i += 1) {
        if (hosts[i].status === "pending" && String(hosts[i].anyZoneSite || "") !== "")
            return String(hosts[i].anyZoneSite)
    }
    return ""
}

// Groups whose consumer list includes `consumerFilter` (empty = no filter).
function filterAutoRuleGroups(groups, consumerFilter) {
    if (!consumerFilter) return groups
    var out = []
    for (var i = 0; i < groups.length; i += 1) {
        var g = groups[i]
        var hit = false
        for (var c = 0; c < g.consumers.length; c += 1) {
            if (String((g.consumers[c] || {}).hostname || "") === consumerFilter) { hit = true; break }
        }
        if (hit) out.push(g)
    }
    return out
}

// Groups whose domain, an observed host, or a consumer hostname contains
// `query` (case-insensitive substring; empty query matches everything).
function searchAutoRuleGroups(groups, query) {
    var q = String(query || "").trim().toLowerCase()
    if (q === "") return groups
    var out = []
    for (var i = 0; i < groups.length; i += 1) {
        var g = groups[i]
        var hit = String(g.domain || "").toLowerCase().indexOf(q) >= 0
        for (var h = 0; !hit && h < g.hosts.length; h += 1) {
            hit = String(g.hosts[h].match || "").toLowerCase().indexOf(q) >= 0
        }
        for (var c = 0; !hit && c < g.consumers.length; c += 1) {
            hit = String((g.consumers[c] || {}).hostname || "").toLowerCase().indexOf(q) >= 0
        }
        if (hit) out.push(g)
    }
    return out
}

// `newest` | `consumers` | `name`, mirroring the sort modes the old
// suggestions inbox offered.
/// Where a group belongs when sorting by what the main route does with it:
/// 0 = at least one address does not open there, 1 = nothing checked yet,
/// 2 = the main route reaches every address in the group.
///
/// "Reaches" is deliberately not read as "you don't need this": a site can
/// complete the connection and answer with a refusal. It only decides ORDER.
function autoRuleGroupMainRouteRank(group) {
    var hosts = (group || {}).hosts || []
    var rank = 2
    for (var i = 0; i < hosts.length; i += 1) {
        var behavior = String(hosts[i].primaryBehavior || "")
        if (behavior === "stalls") return 0
        if (behavior !== "responds") rank = Math.min(rank, 1)
    }
    return rank
}

function sortAutoRuleGroups(groups, mode) {
    var out = groups.slice()
    out.sort(function(a, b) {
        if (mode === "main-route") {
            var r = autoRuleGroupMainRouteRank(a) - autoRuleGroupMainRouteRank(b)
            if (r !== 0) return r
            var dn = b.latestMs - a.latestMs
            return dn !== 0 ? dn : a.domain.localeCompare(b.domain)
        }
        if (mode === "name") return a.domain.localeCompare(b.domain)
        if (mode === "consumers") {
            var d = b.consumers.length - a.consumers.length
            return d !== 0 ? d : a.domain.localeCompare(b.domain)
        }
        var d2 = b.latestMs - a.latestMs
        return d2 !== 0 ? d2 : a.domain.localeCompare(b.domain)
    })
    return out
}

// ---- plural forms and block-notice grouping ----

// CLDR plural category of a whole number under a named rule FAMILY. The
// locale file names its family (`label.plural-rule`), so a language added as
// a file needs no code here; an unknown family counts like English.
function pluralCategory(rule, n) {
    var k = Math.abs(Math.floor(Number(n) || 0))
    switch (String(rule || "")) {
        case "east-slavic":
            var d = k % 10
            var h = k % 100
            if (d === 1 && h !== 11) return "one"
            if (d >= 2 && d <= 4 && (h < 12 || h > 14)) return "few"
            return "many"
        case "none":
            return "other"
        default:
            return k === 1 ? "one" : "other"
    }
}

// Rows of a block notice, in arrival order. Blocks of one program for one
// reason fold into a single row when the reason is `groupable` (the answer
// is about the program or a switch, not the address); every other block
// keeps a row per address, because routing is decided address by address.
function groupBlockNotices(entries, groupableReasons) {
    var rows = []
    var byKey = {}
    for (var i = 0; i < (entries || []).length; i += 1) {
        var e = entries[i] || {}
        var app = String(e.app || "")
        var reason = String(e.reason || "")
        var groupable = app !== "" && (groupableReasons || []).indexOf(reason) >= 0
        var key = groupable
            ? "g|" + app.toLowerCase() + "|" + reason
            : "a|" + String(e.destination || "") + "|" + app.toLowerCase() + "|" + reason
        if (byKey[key] === undefined) {
            byKey[key] = rows.length
            rows.push({ key: key, grouped: groupable, entries: [] })
        }
        rows[byKey[key]].entries.push(e)
    }
    return rows
}

// ---- a VPN client leak protection does not trust by place ----
//
// The service lists programs named like a VPN client that sit where the user
// could have put them, each with the executables of its own product that DO
// sit in a protected install tree. One question per program; on "yes" the
// link provider set is REPLACED with everything confirmed so far plus the
// answer. Twin of `nrr_client_logic::vpn_client_trust`.

function _vpnTrustSamePath(a, b) {
    return String(a || "").toLowerCase() === String(b || "").toLowerCase()
}

function _vpnTrustFileName(path) {
    var parts = String(path || "").trim().split(/[\\\/]/)
    return String(parts[parts.length - 1] || "").trim()
}

function vpnClientTrustOffers(pending) {
    var offers = []
    var has = function (list, path) {
        for (var k = 0; k < list.length; k += 1) {
            if (_vpnTrustSamePath(list[k], path)) return true
        }
        return false
    }
    for (var i = 0; i < (pending || []).length; i += 1) {
        var entry = pending[i] || {}
        var exePath = String(entry["exe-path"] || "").trim()
        if (exePath === "") continue
        var repeat = false
        for (var j = 0; j < offers.length; j += 1) {
            if (_vpnTrustSamePath(offers[j].exePath, exePath)) repeat = true
        }
        if (repeat) continue
        var bundle = []
        var raw = entry["bundled-exe-paths"] || []
        for (var s = 0; s < raw.length; s += 1) {
            var sibling = String(raw[s] || "").trim()
            if (sibling === "" || _vpnTrustSamePath(sibling, exePath) || has(bundle, sibling)) continue
            bundle.push(sibling)
        }
        offers.push({ exePath: exePath, name: _vpnTrustFileName(exePath), bundledExePaths: bundle })
    }
    return offers
}

function vpnClientTrustConfirmedApps(existing, offer, withBundle) {
    var out = []
    var push = function (exePath, displayName) {
        var path = String(exePath || "").trim()
        if (path === "") return
        for (var k = 0; k < out.length; k += 1) {
            if (_vpnTrustSamePath(out[k]["exe-path"], path)) return
        }
        var name = String(displayName || "").trim()
        out.push({ "exe-path": path, "display-name": name !== "" ? name : _vpnTrustFileName(path) })
    }
    for (var i = 0; i < (existing || []).length; i += 1) {
        var app = existing[i] || {}
        push(app["exe-path"], app["display-name"])
    }
    var o = offer || {}
    push(o.exePath, o.name)
    if (withBundle) {
        var bundle = o.bundledExePaths || []
        for (var b = 0; b < bundle.length; b += 1) push(bundle[b], "")
    }
    return out
}

// The link provider set after the user removes `exePath`: every other entry,
// unchanged and in order.
function vpnClientTrustRemovedApps(existing, exePath) {
    var path = String(exePath || "").trim()
    var out = []
    for (var i = 0; i < (existing || []).length; i += 1) {
        var app = existing[i] || {}
        if (!_vpnTrustSamePath(String(app["exe-path"] || "").trim(), path)) out.push(app)
    }
    return out
}

// The "Your VPN client" picker: rows are what discovery found plus every
// stored program it did not find; it opens with the stored ones ticked, and a
// confirm keeps any stored program the list did not show. Rows are
// `{ displayName, exePath, running, source, interfaceName }`.
// What each confirmed program is called: its name, else its file name.
function vpnProviderNames(apps) {
    var out = []
    for (var i = 0; i < (apps || []).length; i += 1) {
        var app = apps[i] || {}
        var name = String(app["display-name"] || "").trim()
        out.push(name !== "" ? name : _vpnTrustFileName(app["exe-path"]))
    }
    return out
}

function vpnPickerTickable(row) {
    var r = row || {}
    return String(r.source || "") !== "kernel-tunnel" && String(r.exePath || "").trim() !== ""
}

function _vpnPickerStoredName(stored, path) {
    for (var i = 0; i < (stored || []).length; i += 1) {
        var app = stored[i] || {}
        if (_vpnTrustSamePath(String(app["exe-path"] || "").trim(), path)) {
            var name = String(app["display-name"] || "").trim()
            return name
        }
    }
    return ""
}

function _vpnPickerShows(rows, path) {
    for (var i = 0; i < rows.length; i += 1) {
        if (vpnPickerTickable(rows[i]) && _vpnTrustSamePath(String(rows[i].exePath || "").trim(), path))
            return true
    }
    return false
}

function vpnPickerRows(found, stored) {
    var rows = []
    for (var i = 0; i < (found || []).length; i += 1) {
        var f = found[i] || {}
        rows.push({
            displayName: String(f.displayName || ""),
            exePath: String(f.exePath || "").trim(),
            running: f.running === true,
            source: String(f.source || ""),
            interfaceName: String(f.interfaceName || "")
        })
    }
    for (var j = 0; j < (stored || []).length; j += 1) {
        var app = stored[j] || {}
        var path = String(app["exe-path"] || "").trim()
        if (path === "" || _vpnPickerShows(rows, path)) continue
        var name = String(app["display-name"] || "").trim()
        rows.push({
            displayName: name !== "" ? name : _vpnTrustFileName(path),
            exePath: path,
            running: false,
            source: "confirmed",
            interfaceName: ""
        })
    }
    return rows
}

function vpnPickerPreselected(rows, stored) {
    var out = []
    for (var i = 0; i < (rows || []).length; i += 1) {
        if (!vpnPickerTickable(rows[i])) continue
        var path = String(rows[i].exePath || "").trim()
        var isStored = false
        for (var j = 0; j < (stored || []).length; j += 1) {
            if (_vpnTrustSamePath(String((stored[j] || {})["exe-path"] || "").trim(), path)) isStored = true
        }
        var repeat = false
        for (var k = 0; k < out.length; k += 1) {
            if (_vpnTrustSamePath(out[k], path)) repeat = true
        }
        if (isStored && !repeat) out.push(path)
    }
    return out
}

function vpnPickerResultApps(rows, selected, stored) {
    var list = rows || []
    var out = []
    var push = function (path, name) {
        for (var k = 0; k < out.length; k += 1) {
            if (_vpnTrustSamePath(out[k]["exe-path"], path)) return
        }
        out.push({ "exe-path": path, "display-name": name !== "" ? name : _vpnTrustFileName(path) })
    }
    for (var i = 0; i < list.length; i += 1) {
        if (!vpnPickerTickable(list[i])) continue
        var path = String(list[i].exePath || "").trim()
        var ticked = false
        for (var s = 0; s < (selected || []).length; s += 1) {
            if (_vpnTrustSamePath(String(selected[s] || "").trim(), path)) ticked = true
        }
        if (!ticked) continue
        var name = _vpnPickerStoredName(stored, path)
        push(path, name !== "" ? name : String(list[i].displayName || "").trim())
    }
    for (var j = 0; j < (stored || []).length; j += 1) {
        var app = stored[j] || {}
        var kept = String(app["exe-path"] || "").trim()
        if (kept === "" || _vpnPickerShows(list, kept)) continue
        push(kept, String(app["display-name"] || "").trim())
    }
    return out
}

// `nrr_client_logic::vpn_client_trust::picker_link_offer`: the running
// programs tied by a distinctive word to the additional link's adapter name.
var _LINK_TIE_GENERIC_WORDS = [
    "adapter", "and", "app", "appdata", "applications", "apps", "bin", "channel",
    "client", "connection", "contents", "data", "driver", "ethernet", "exe", "files",
    "for", "gui", "interface", "lib", "local", "macos", "miniport", "network",
    "offload", "opt", "program", "programs", "roaming", "sbin", "service", "share",
    "system32", "tap", "the", "tun", "tunnel", "users", "usr", "virtual", "vpn", "windows",
    "wintun", "x64", "x86"
]

function _linkTieWords(raw) {
    var lowered = String(raw || "").replace(/[A-Z]+/g, function (m) { return m.toLowerCase() })
    if (lowered.length >= 4 && lowered.slice(-4) === ".exe") lowered = lowered.slice(0, -4)
    var parts = lowered.split(/[ \t\\\/\-_()\[\],:—–]/)
    var words = []
    for (var i = 0; i < parts.length; i += 1) {
        var word = parts[i].replace(/^\.+|\.+$/g, "")
        if (word.length < 3 || /^[0-9.]+$/.test(word)
                || _LINK_TIE_GENERIC_WORDS.indexOf(word) >= 0 || words.indexOf(word) >= 0) continue
        words.push(word)
    }
    return words
}

function _linkTieShares(words, raw) {
    var own = _linkTieWords(raw)
    for (var i = 0; i < own.length; i += 1) {
        if (words.indexOf(own[i]) >= 0) return true
    }
    return false
}

function _linkTieStripExe(name) {
    var s = String(name || "")
    return s.length >= 4 && s.slice(-4).toLowerCase() === ".exe" ? s.slice(0, -4) : s
}

// `local.vpn.discover` candidates as the picker's found rows.
function vpnDiscoveredRows(candidates) {
    var out = []
    for (var i = 0; i < (candidates || []).length; i += 1) {
        var c = candidates[i] || {}
        var exe = c.exePath || c["exe-path"] || null
        out.push({
            displayName: String(c.displayName || c["display-name"] || ""),
            exePath: (exe === null || exe === undefined) ? "" : String(exe),
            running: c.running === true,
            source: String(c.source || ""),
            interfaceName: String(c["interface"] || "")
        })
    }
    return out
}

// Ledger id of the "is this your VPN?" offer for one additional adapter: the
// window and the tray share it, so an answer on one silences both.
function vpnClientOfferNoticeId(linkName) {
    return "vpn-client-offer:" + String(linkName || "").trim().toLowerCase()
}

function vpnPickerLinkOffer(rows, linkName) {
    var words = _linkTieWords(linkName)
    var paths = []
    var name = ""
    if (words.length === 0) return { name: "", exePaths: [] }
    for (var i = 0; i < (rows || []).length; i += 1) {
        var row = rows[i] || {}
        if (!vpnPickerTickable(row) || row.running !== true) continue
        var path = String(row.exePath || "").trim()
        var ownName = String(row.displayName || "").trim()
        if (!_linkTieShares(words, path) && !_linkTieShares(words, ownName)) continue
        var repeat = false
        for (var k = 0; k < paths.length; k += 1) {
            if (_vpnTrustSamePath(paths[k], path)) repeat = true
        }
        if (repeat) continue
        paths.push(path)
        if (name === "" && _linkTieShares(words, ownName)) name = _linkTieStripExe(ownName)
    }
    if (name === "" && paths.length > 0) name = _linkTieStripExe(_vpnTrustFileName(paths[0]))
    return { name: name, exePaths: paths }
}

// `nrr_client_logic::vpn_gateway_trust`: the question asked when leak
// protection stopped another VPN reaching its gateway, and the list an answer
// writes (`route.vpn-gateways.set` replaces it whole).
function _vpnGatewaySame(a, b) {
    return String(a || "").trim().toLowerCase() === String(b || "").trim().toLowerCase()
}

function vpnGatewayOffers(pending) {
    var offers = []
    for (var i = 0; i < (pending || []).length; i += 1) {
        var entry = pending[i] || {}
        var address = String(entry["address"] || "").trim()
        if (address === "") continue
        var repeat = false
        for (var j = 0; j < offers.length; j += 1) {
            if (_vpnGatewaySame(offers[j].address, address)) repeat = true
        }
        if (repeat) continue
        var program = String(entry["program"] || "").trim()
        offers.push({ address: address, program: program, name: _vpnTrustFileName(program) })
    }
    return offers
}

// One reading of a standing question (from its push or the snapshot): raise
// the notice when something not announced yet is waiting, and remember what is
// waiting now, so a re-read repeats nothing and an answered item asked again
// later is news again. `keys` compare case-insensitively.
function standingOfferStep(shown, keys) {
    var before = {}
    for (var i = 0; i < (shown || []).length; i += 1) before[String(shown[i])] = true
    var now = []
    var raise = false
    for (var j = 0; j < (keys || []).length; j += 1) {
        var key = String(keys[j] || "").trim().toLowerCase()
        if (key === "" || now.indexOf(key) >= 0) continue
        now.push(key)
        if (before[key] !== true) raise = true
    }
    return { raise: raise, shown: now }
}

function vpnGatewaysConfirmed(existing, offer) {
    var out = []
    var push = function (address, program) {
        var a = String(address || "").trim()
        if (a === "") return
        for (var k = 0; k < out.length; k += 1) {
            if (_vpnGatewaySame(out[k]["address"], a)) return
        }
        out.push({ "address": a, "program": String(program || "").trim() })
    }
    for (var i = 0; i < (existing || []).length; i += 1) {
        var g = existing[i] || {}
        push(g["address"], g["program"])
    }
    var o = offer || {}
    push(o.address, o.program)
    return out
}

function vpnGatewaysRemoved(existing, address) {
    var out = []
    for (var i = 0; i < (existing || []).length; i += 1) {
        var g = existing[i] || {}
        if (!_vpnGatewaySame(g["address"], address)) out.push(g)
    }
    return out
}

// `nrr_client_logic::doh_resolvers::rebase`. `doh.resolvers.set` replaces the
// machine's whole list: the editor's rows (opened as `base`) go over a fresh
// read by address. `removed` says the user dropped a row the editor opened
// with, which the write must declare (`drop-seeded`).
function _dohRow(r) {
    var o = r || {}
    return {
        "target-kind": String(o["target-kind"] || "host"),
        "target": String(o["target"] || ""),
        "comment": String(o["comment"] || ""),
        "enabled": o["enabled"] !== false
    }
}
function _dohKey(r) {
    return String(r["target"] || "").trim().toLowerCase()
}
function _dohByKey(rows) {
    var map = {}
    for (var i = 0; i < rows.length; i += 1) {
        var k = _dohKey(rows[i])
        if (k !== "" && !Object.prototype.hasOwnProperty.call(map, k)) map[k] = rows[i]
    }
    return map
}
function dohResolversRebase(base, edited, fresh) {
    var b = (base || []).map(_dohRow)
    var e = (edited || []).map(_dohRow)
    var f = (fresh || []).map(_dohRow)
    var has = function (map, k) { return Object.prototype.hasOwnProperty.call(map, k) }
    var baseRows = _dohByKey(b)
    var editedRows = _dohByKey(e)
    var removed = false
    for (var bk in baseRows) {
        if (has(baseRows, bk) && !has(editedRows, bk)) removed = true
    }
    var out = []
    var seen = {}
    for (var i = 0; i < f.length; i += 1) {
        var k = _dohKey(f[i])
        if (k === "" || has(seen, k)) continue
        var next = f[i]
        if (has(baseRows, k)) {
            if (!has(editedRows, k)) continue
            var was = baseRows[k]
            var now = editedRows[k]
            if (now["comment"] !== was["comment"]) next["comment"] = now["comment"]
            if (now["enabled"] !== was["enabled"]) next["enabled"] = now["enabled"]
        }
        out.push(next)
        seen[k] = true
    }
    for (var j = 0; j < e.length; j += 1) {
        var ek = _dohKey(e[j])
        if (ek === "" || has(seen, ek) || has(baseRows, ek)) continue
        out.push(e[j])
        seen[ek] = true
    }
    return { "resolvers": out, "removed": removed }
}

// `nrr_shared::glob::glob_match`: `*` is the only wildcard, `?` is literal.
// Characters compare per code point under Unicode lowercasing (final sigma
// folds to sigma); both sides implement it identically, and the vectors in
// `core/client-logic/tests/vectors/glob_match.json` hold them together.
function _globFold(cp) {
    if (cp < 128) return (cp >= 65 && cp <= 90) ? String.fromCharCode(cp + 32) : String.fromCharCode(cp)
    return String.fromCodePoint(cp).toLowerCase().replace(/\u03c2/g, "\u03c3")
}
function _globEq(a, b) {
    return a === b || _globFold(a) === _globFold(b)
}
function _globWidth(cp) {
    return cp > 0xffff ? 2 : 1
}
function globMatch(pattern, text) {
    var pat = String(pattern), txt = String(text)
    var p = 0, t = 0
    var starP = -1, starT = 0
    for (;;) {
        if (p < pat.length && pat.charCodeAt(p) === 42) {
            while (p < pat.length && pat.charCodeAt(p) === 42) p += 1
            if (p === pat.length) return true
            starP = p
            starT = t
            continue
        }
        if (p < pat.length && t < txt.length) {
            var pc = pat.codePointAt(p), tc = txt.codePointAt(t)
            if (_globEq(pc, tc)) {
                p += _globWidth(pc)
                t += _globWidth(tc)
                continue
            }
        }
        if (p === pat.length && t === txt.length) return true
        if (starP >= 0 && starT < txt.length) {
            starT += _globWidth(txt.codePointAt(starT))
            p = starP
            t = starT
        } else {
            return false
        }
    }
}

function _globFoldStr(text) {
    var out = ""
    for (var i = 0; i < text.length;) {
        var cp = text.codePointAt(i)
        out += _globFold(cp)
        i += _globWidth(cp)
    }
    return out
}

// `without_rule_flags`: a table's program value as the service matches it,
// `+children` / `+override` after the first word taken off.
function _appRuleBareValue(value) {
    var v = String(value || ""), words = [], start = -1
    for (var i = 0; i <= v.length; i += 1) {
        var space = i === v.length || _rustIsSpaceUnit(v.charCodeAt(i))
        if (space && start >= 0) { words.push(v.substring(start, i)); start = -1 }
        else if (!space && start < 0) start = i
    }
    var kept = [], dropped = false
    for (var k = 0; k < words.length; k += 1) {
        if (k > 0 && (words[k] === "+children" || words[k] === "+override")) dropped = true
        else kept.push(words[k])
    }
    return dropped ? kept.join(" ") : v
}

// `nrr_client_logic::app_routes::plan_app_route_assignments`: which application
// rules an app-group / virtual-machine route assignment removes, retargets
// (to secondary, enabled) or adds. Indexes point into `rules`
// ({value, route, enabled}, compared without their flags); `assignments`
// are {value, route}.
function planAppRouteAssignments(rules, assignments) {
    var list = rules || [], todo = assignments || []
    var removed = []
    var plan = { remove: [], retarget: [], add: [] }
    var i, k
    for (i = 0; i < list.length; i += 1) removed.push(false)
    for (k = 0; k < todo.length; k += 1) {
        var pv = String(todo[k].value || "")
        if (String(todo[k].route || "") !== "primary" || pv === "") continue
        for (i = 0; i < list.length; i += 1) {
            if (!removed[i] && globMatch(_appRuleBareValue(list[i].value), pv)) removed[i] = true
        }
    }
    var entries = []
    for (i = 0; i < list.length; i += 1) {
        if (removed[i]) { plan.remove.push(i); continue }
        entries.push({
            index: i,
            value: _appRuleBareValue(list[i].value),
            ready: String(list[i].route || "") === "secondary" && list[i].enabled !== false
        })
    }
    for (k = 0; k < todo.length; k += 1) {
        var sv = String(todo[k].value || "")
        if (String(todo[k].route || "") !== "secondary" || sv === "") continue
        var wanted = _globFoldStr(sv), found = -1
        for (i = 0; i < entries.length; i += 1) {
            if (_globFoldStr(entries[i].value) === wanted) { found = i; break }
            if (found < 0 && globMatch(entries[i].value, sv)) found = i
        }
        if (found >= 0) {
            if (!entries[found].ready) {
                entries[found].ready = true
                if (entries[found].index >= 0) plan.retarget.push(entries[found].index)
            }
        } else {
            plan.add.push(sv)
            entries.push({ index: -1, value: sv, ready: true })
        }
    }
    return plan
}

// `nrr_client_logic::app_routes::app_route_of`: the route the enabled
// application rules ({value, route, enabled}) give `program`; the first rule
// that covers it decides, "primary" when none does.
function appRouteOf(rules, program) {
    var list = rules || []
    for (var i = 0; i < list.length; i += 1) {
        if (list[i].enabled !== false && globMatch(_appRuleBareValue(list[i].value), String(program || ""))) {
            return String(list[i].route || "primary")
        }
    }
    return "primary"
}

// `nrr_client_logic::app_routes::group_route`: the route all of `programs`
// share, "mixed" when they differ, "primary" for a group with none.
function groupRouteOf(rules, programs) {
    var names = programs || []
    if (names.length === 0) return "primary"
    var first = appRouteOf(rules, names[0])
    for (var i = 1; i < names.length; i += 1) {
        if (appRouteOf(rules, names[i]) !== first) return "mixed"
    }
    return first
}

// The order of a full reset. The service is restarted last: every earlier
// step needs it answering, and a reset ends as a fresh install does, with the
// service running. No step writes a rule book: after the purge the user reads
// the baseline, like a new one.
var FULL_RESET_ORDER = ["clear-logs", "reset-sidecar", "purge-principal-data",
    "restart-service"]

// What a full reset does after the steps done so far. `done` is a list of
// { step, result } in the order run, result "ok" | "failed" | "forbidden" |
// "skipped". A failed step does not abort the next ones, except a refused
// purge when the client cannot elevate by itself: the flow stops
// ("needs-elevation") before the service is touched. Otherwise
// { action: "run", step } or, after the last step,
// { action: "finish", cleared, restarted } (purge "ok", restart "ok").
function fullResetNext(canElevate, done) {
    var list = done || []
    var out = { action: "", step: "", cleared: false, restarted: false, why: "" }
    if (list.length > 0) {
        var last = list[list.length - 1]
        if (last.result === "forbidden" && canElevate !== true
                && last.step === "purge-principal-data") {
            out.action = "stop"
            out.step = last.step
            out.why = "needs-elevation"
            return out
        }
    }
    if (list.length < FULL_RESET_ORDER.length) {
        out.action = "run"
        out.step = FULL_RESET_ORDER[list.length]
        return out
    }
    var ok = function(step) {
        for (var i = 0; i < list.length; i += 1) {
            if (list[i].step === step && list[i].result === "ok") return true
        }
        return false
    }
    out.action = "finish"
    out.cleared = ok("purge-principal-data")
    out.restarted = ok("restart-service")
    return out
}
// Derived solely from the current service status; the caller's OS elevation
// is never evidence that they own the managed policy.
function managedPolicyView(status) {
    var unknown = {mode: "unknown", owner: null, canRequest: false,
        rulesLocked: false, configurationSupported: false, ownerSelectionSupported: false, ownerCandidate: null,
        enforcementConfirmed: false,
        recoveryRequired: false, lastTransitionPhase: null}
    if (!status || typeof status.enabled !== "boolean"
            || typeof status.revision !== "string"
            || typeof status["caller-is-owner"] !== "boolean"
            || typeof status["configuration-supported"] !== "boolean"
            || (status["owner-selection-supported"] !== undefined
                && typeof status["owner-selection-supported"] !== "boolean")
            || (status["owner-candidate"] != null && typeof status["owner-candidate"] !== "string")
            || typeof status["enforcement-confirmed"] !== "boolean"
            || (status["recovery-required"] !== undefined
                && typeof status["recovery-required"] !== "boolean")
            || (status["last-transition-phase"] != null
                && typeof status["last-transition-phase"] !== "string")) return unknown
    var selected = status["selected-owner"]
    if (selected !== null && selected !== undefined && typeof selected !== "string") return unknown
    var owner = typeof selected === "string" && selected !== "" ? selected : null
    if ((status.enabled && owner === null) || (!status.enabled && status["caller-is-owner"])) return unknown
    var restricted = status.enabled && !status["caller-is-owner"]
    var recovery = status["recovery-required"] === true
    var phase = status["last-transition-phase"]
    var knownPhases = ["prepared", "guarded", "applying", "verified", "committed", "restored"]
    var validChange = !recovery && /^(0|[1-9][0-9]{0,18})$/.test(status.revision)
        && !/[^0-9]/.test(status.revision)
        && (status.revision.length < 19 || status.revision <= "9223372036854775807")
    var canSelect = status["owner-selection-supported"] === true && !status.enabled && validChange
    var candidate = status["owner-candidate"]
    return {mode: status.enabled ? "managed" : "independent", owner: owner,
        canRequest: restricted && !recovery, rulesLocked: restricted || recovery,
        configurationSupported: status["configuration-supported"] && validChange,
        ownerSelectionSupported: canSelect,
        ownerCandidate: canSelect && candidate !== "unix:uid:0" && candidate !== "mac:uid:0"
            && validManagedPolicyOwner(candidate)
            ? candidate : null,
        enforcementConfirmed: status["enforcement-confirmed"] && !recovery,
        recoveryRequired: recovery, lastTransitionPhase: recovery && knownPhases.indexOf(phase) >= 0 ? phase : null}
}

function managedPolicyChange(status, reviewedRevision, enabled, ownerInput) {
    var view = managedPolicyView(status)
    if (!status || typeof enabled !== "boolean" || status.revision !== reviewedRevision) return null
    var owner
    if (!enabled && !status.enabled) {
        owner = ownerInput === "" ? null : ownerInput
        if (!view.ownerSelectionSupported || owner === view.owner) return null
        if (owner !== null && !validManagedPolicyOwner(owner)) return null
    } else {
        if (!view.configurationSupported) return null
        owner = enabled ? ownerInput : view.owner
        if (!validManagedPolicyOwner(owner)) return null
    }
    return {"expected-revision": status.revision, enabled: enabled, "selected-owner": owner}
}

function validManagedPolicyOwner(owner) {
    if (typeof owner !== "string" || owner.length > 184) return false
    var decimal = function(part) {
        return /^(0|[1-9][0-9]*)$/.test(part) && !/[^0-9]/.test(part)
    }
    if (owner.indexOf("S-1-") === 0) {
        var parts = owner.slice(4).split("-")
        return parts.length >= 2 && parts.every(decimal)
    }
    var prefix = /^(unix:uid:|mac:uid:)/.exec(owner)
    return !!prefix && decimal(owner.slice(prefix[0].length))
}
