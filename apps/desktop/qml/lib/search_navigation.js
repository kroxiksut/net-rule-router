.pragma library

// Pure search ranking shared with nrr-client-logic through test vectors.

// The search catalog resolves these same localized templates as TUI's Texts.
// Return only a template key: the caller supplies UI translations and names.
function searchTemplate(id, primary, secondary) {
    var primaryOnly = {
        "settings.routing.primary-probe.auto": "custom-primary-probe",
        "settings.routing.kill-switch.allow-dns-label": "custom-allow-dns"
    }
    var secondaryOnly = {
        "settings.routing.vpn-client.external-address-auto": "custom-external-address-auto",
        "settings.routing.vpn-client.external-address-auto-note": "custom-external-address-auto-note",
        "settings.diagnostics.routing-stop.persist.label": "custom-routing-persist",
        "settings.routing.fake-ip-instant-rst.label": "custom-instant-rst",
        "settings.routing.kill-switch.shared-strict-label": "custom-shared-strict-label",
        "settings.routing.liveness-window.label": "custom-liveness-label",
        "diag.outage-blocks.title": "custom-outage-title",
        "settings.routing.forwarded-traffic.choice": "custom-forwarded-choice",
        "settings.routing-behavior.include-subdomains.note": "custom-subdomains-note",
        "settings.routing-behavior.shared-ip.note": "custom-shared-ip-note",
        "settings.routing.doh-lockdown.note": "custom-doh-note",
        "settings.routing.dns-compatibility.check-secondary": "custom-dns-check-secondary",
        "tray.external-address.title": "custom-external-address-title",
        "notifications.unassigned-tunnel.title": "custom-unassigned-title",
        "notifications.enforcement.secondary-down.title": "custom-secondary-down-title"
    }
    var either = {
        "settings.routing.leak-protection.note-sites": "custom-leak-sites",
        "settings.routing.kill-switch.allow-dns-note": "custom-allow-dns-note",
        "settings.routing.dns-via-secondary.note": "custom-dns-secondary-note",
        "settings.routing.liveness-window.note": "custom-liveness-note"
    }
    var has = Object.prototype.hasOwnProperty
    var key = (primary && has.call(primaryOnly, id) && primaryOnly[id]) ||
        (secondary && has.call(secondaryOnly, id) && secondaryOnly[id]) ||
        ((primary || secondary) && has.call(either, id) && either[id])
    return key ? "tui.settings." + key : ""
}

// A catalog entry is offered in the GUI only when the shell knows how to
// navigate to it. Keep destination details here so the catalog test exercises
// the same mapping the sidebar uses when the user activates a result.
function guiDestination(id, descriptor) {
    switch (id) {
    case "section.interfaces": return { section: "interfaces-routes" }
    case "section.rules": return { section: "rules" }
    case "section.diagnostics": return { section: "diagnostics" }
    case "section.logs": return { section: "logs" }
    case "section.settings": return { section: "settings" }
    case "section.trace": return { section: "conn-trace" }
    case "section.outage-blocks": return { section: "outage-blocks" }
    case "section.cache": return { section: "cache" }
    case "section.suggestions": return { section: "rule-suggestions", action: "open-suggestions" }
    case "section.overlaps": return { section: "rule-overlaps", action: "open-overlaps" }
    case "section.app-groups": return { section: "interfaces-routes", action: "open-app-groups" }
    case "section.virtual-machines": return { section: "rule-virtual-machines" }
    case "action.check-rules-sync": return { section: "rules", action: "check-rules-sync" }
    case "action.about": return { section: "settings", action: "about" }
    case "action.project-information": return { section: "settings", action: "about" }
    case "action.licenses": return { section: "settings", action: "licenses" }
    case "action.license-eula": return { section: "settings", action: "license-eula" }
    case "action.emergency-reset-script": return { section: "settings", action: "license-eula" }
    case "action.license-third-party": return { section: "settings", action: "license-third-party" }
    case "action.documentation": return { section: "settings", action: "documentation" }
    case "action.check-updates": return { section: "settings", action: "check-updates" }
    case "action.load-rules": return { section: "rules", action: "load-rules" }
    case "action.export-rules": return { section: "rules", action: "export-rules" }
    case "action.export-settings": return { section: "settings", action: "export-settings" }
    case "action.check-service": return { section: "diagnostics", action: "check-service" }
    case "action.safe-rollback": return { section: "rules", action: "safe-rollback" }
    case "action.open-logs-folder": return { section: "logs", action: "logs-folder" }
    case "action.open-community": return { section: "settings", action: "telegram" }
    case "action.open-notification-center": return { section: "settings", action: "notification-center" }
    case "setting.leak-protection": return { section: "settings", action: "leak-protection" }
    case "setting.language": return { section: "settings", action: "language" }
    case "action.refresh-connections": return { section: "interfaces-routes", action: "refresh-connections" }
    case "action.check-site": return { section: "diagnostics", action: "check-site" }
    case "action.add-rule": return { section: "rules", action: "add-rule" }
    default:
        if (descriptor && (descriptor.kind === "setting" || descriptor.kind === "action")
                && ["cache", "conn-trace", "diagnostics", "interfaces-routes", "logs", "outage-blocks", "rules"].indexOf(descriptor.gui_section) >= 0)
            return { section: descriptor.gui_section, action: "section-setting" }
        // Static settings carry their owning category in the catalogue. The
        // setting itself supplies the stable target ID when its loader opens.
        if (descriptor && (descriptor.kind === "setting" || descriptor.kind === "section" || descriptor.kind === "action")
                && ["application", "notifications", "diagnostics", "traffic", "routing",
                    "service", "presets", "experimental", "updates", "browser-extension"].indexOf(descriptor.gui_category) >= 0)
            return { section: "settings", action: descriptor.kind === "section" ? "category" : "setting", category: descriptor.gui_category }
        return null
    }
}

function supportsRequirements(requires, supports) {
    // Native Qt context properties expose QVariantList as a V4Sequence:
    // instanceof Array is true, but Array.isArray is false. Reject plain
    // objects and missing requirements instead of treating them as an empty list.
    if (!Array.isArray(requires) && !(requires instanceof Array)) return false
    for (var i = 0; i < requires.length; i += 1) {
        if (requires[i] !== "killSwitch" || !supports || supports[requires[i]] !== true) return false
    }
    return true
}

function rank(query, entries) {
    var needle = normalise(query)
    if (needle === "") return []
    var found = []
    for (var i = 0; i < entries.length; i += 1) {
        var strength = matchRank(needle, entries[i])
        if (strength !== null) found.push({ strength: strength, index: i, id: entries[i].id })
    }
    found.sort(function(a, b) {
        if (a.strength !== b.strength) return a.strength - b.strength
        return a.index - b.index
    })
    return found.map(function(item) { return item.id })
}

function matchRank(needle, entry) {
    var title = normalise(entry.title)
    if (title === needle) return 0
    if (startsWithWord(title, needle)) return 1
    if (title.indexOf(needle) >= 0) return 2
    var aliases = entry.aliases || []
    for (var i = 0; i < aliases.length; i += 1)
        if (normalise(aliases[i]).indexOf(needle) >= 0) return 3
    if (normalise(entry.path).indexOf(needle) >= 0) return 4
    return normalise(entry.description).indexOf(needle) >= 0 ? 5 : null
}

function normalise(value) {
    return String(value || "").trim().replace(/\s+/g, " ").toLowerCase().replace(/\u03c2/g, "σ")
}

function startsWithWord(haystack, needle) {
    if (haystack.indexOf(needle) === 0) return true
    var words = haystack.split(" ")
    for (var i = 1; i < words.length; i += 1)
        if (words[i].indexOf(needle) === 0) return true
    return false
}
