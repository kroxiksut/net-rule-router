//! Locale text for the terminal: the same `locales/*.json` the GUI reads, through
//! the shared loader, and the language choice `--lang` → system → English.

use std::collections::BTreeMap;

use nrr_shared::localization::{load_locale_state, translate_or};

/// A locale key with its English text, used when no locale file is found (a
/// binary run outside its package). The locale files stay the source of truth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub id: &'static str,
    pub en: &'static str,
}

/// Shorthand for the key tables.
pub const fn key(id: &'static str, en: &'static str) -> Key {
    Key { id, en }
}

/// A counted noun: the locale family `<stem>one|few|many|other` and the English
/// texts used where no file has them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plural {
    pub stem: &'static str,
    pub one: &'static str,
    pub other: &'static str,
}

impl Plural {
    /// Every form a locale file may carry; `one` and `other` must exist.
    #[cfg(test)]
    pub fn required_ids(self) -> [String; 2] {
        [format!("{}one", self.stem), format!("{}other", self.stem)]
    }
}

/// The resolved strings of one language.
#[derive(Clone, Debug)]
pub struct Texts {
    map: BTreeMap<String, String>,
    language: String,
    route_labels: [String; 2],
}

/// A language the locale files offer: its id and its name in itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Language {
    pub id: String,
    pub name: String,
}

/// Every language a locale file was found for; the list is never written in
/// code, a dropped-in file adds to it.
pub fn available_languages() -> Vec<Language> {
    load_locale_state()
        .descriptors
        .into_iter()
        .map(|d| Language {
            name: if d.native_label.is_empty() {
                d.label
            } else {
                d.native_label
            },
            id: d.id,
        })
        .collect()
}

impl Texts {
    #[cfg(test)]
    pub(crate) fn fallback_only() -> Self {
        Self {
            map: BTreeMap::new(),
            language: "en".to_owned(),
            route_labels: Default::default(),
        }
    }

    /// Loads the locale files once and picks the language: the explicit choice,
    /// else the first system candidate this build translates, else English.
    pub fn load(explicit: Option<&str>, system_candidates: &[String]) -> Self {
        let state = load_locale_state();
        let available: Vec<String> = state.descriptors.iter().map(|d| d.id.clone()).collect();
        let language = choose_language(explicit, system_candidates, &available);
        let map = state
            .catalog
            .get(&language)
            .or_else(|| state.catalog.get("en"))
            .cloned()
            .unwrap_or_default();
        Self {
            map,
            language,
            route_labels: Default::default(),
        }
    }

    /// The id of the language the texts are in.
    pub fn language(&self) -> &str {
        &self.language
    }

    pub fn get(&self, key: Key) -> String {
        self.resolve(key.id, key.en)
    }

    fn resolve(&self, id: &str, fallback: &str) -> String {
        // These sentences mention both roles. Use one localized template and
        // substitute in one pass: a user-supplied name may itself contain a
        // placeholder such as `{secondary}`.
        if self.route_labels.iter().any(|label| !label.is_empty()) {
            let template = match id {
                "notifications.enforcement.no-policy.body" => Some(("tui.settings.custom-no-policy-body", "Your connections are not chosen yet, so your rules are not working. Choose connection “{primary}” and connection “{secondary}”.")),
                "notifications.enforcement.no-policy.suggest-body" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggest-body", "Your rules do not work until you confirm it. Rules for connection “{secondary}” wait until you choose one.")),
                "notifications.enforcement.primary-down.body" => Some(("tui.settings.custom-primary-down-body", "Traffic not routed to connection “{secondary}” has nowhere to go until connection “{primary}” comes back. Check the cable or Wi-Fi, or choose another connection for “{primary}”.")),
                "notifications.enforcement.primary-no-way-out.body" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-primary-no-way-body", "Connection “{primary}” has no gateway, so traffic your rules do not route follows the system instead. Choose an adapter that reaches the internet for connection “{primary}”.")),
                "notifications.enforcement.secondary-down.body" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-secondary-down-body", "Everything your rules send there is being held until it comes back — that is the protection doing its job, not a fault. Start the connection, or move those rules to connection “{primary}”.")),
                "dialog.first-run-wizard.secondary-adapter-deferred" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-wizard-secondary-deferred", "You can assign it any time in Connections. Until then, with leak protection on, the traffic your rules send that way is blocked instead of leaking through connection “{primary}”.")),
                "dialog.first-run-wizard.review-no-primary" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-wizard-review-no-primary", "Until connection “{primary}” is chosen, your rules do not work. You can choose it later in Connections.")),
                "dialog.leak-holds-now.effect" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-leak-holds-effect", "Your local network and what your rules send through connection “{primary}” keep working.")),
                "settings.routing.kill-switch.allow-dns-label" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-allow-dns", "While everything is held, look up site names through connection “{primary}”")),
                "settings.routing.leak-protection.note-off" => Some(("tui.settings.custom-leak-off", "If connection “{secondary}” drops, traffic continues through connection “{primary}”.")),
                "settings.routing.leak-protection.note-sites" => Some(("tui.settings.custom-leak-sites", "What your rules send through connection “{secondary}” never goes out through connection “{primary}” while strict protection is on, as it is by default. Everything else keeps working, though a few ordinary sites may not open until connection “{secondary}” is back.")),
                "settings.routing.leak-protection.note-everything" => Some(("tui.settings.custom-leak-everything", "Nothing leaves except through connection “{secondary}”, your local network, and what your rules send through connection “{primary}”. If connection “{secondary}” drops, the internet waits until it returns.")),
                "settings.routing.kill-switch.allow-dns-note" => Some(("tui.settings.custom-allow-dns-note", "On by default: site names continue to resolve while connection “{secondary}” is down, only through DNS servers of connection “{primary}” and only on the DNS port. Those servers, usually your provider’s, can see the sites you open, including those your rules send through “{secondary}”; the traffic itself stays held. Turn this off for strict blocking: with name lookups blocked too, nothing works until “{secondary}” returns.")),
                "settings.routing.kill-switch.shared-strict-note" => Some(("tui.settings.custom-shared-strict-note", "On (the default): safer. Traffic for routed sites does not leave through connection “{primary}”, but some ordinary sites may not open until “{secondary}” returns. Off: more convenient. Ordinary sites keep opening while “{secondary}” is down, but some routed-site traffic may leave through “{primary}”.")),
                "settings.routing.dns-via-secondary.note" => Some(("tui.settings.custom-dns-secondary-note", "Names from your rules for connection “{secondary}” are always resolved through it while it is up. When enabled, NetRuleRouter also sends its other own queries to public DNS services (Cloudflare, Google, Quad9) through “{secondary}”, so your provider cannot see or change those answers. Your programs’ other DNS queries still go to the provider’s resolver. If “{secondary}” is unavailable, queries use connection “{primary}”. Off by default.")),
                "settings.routing.liveness-window.note" => Some(("tui.settings.custom-liveness-note", "Optional. When set, NetRuleRouter actively pings the next hop of connection “{secondary}”; if it stays unreachable for this many seconds, “{secondary}” counts as down even though the adapter is still up and no traffic has failed yet: with leak protection on, what it carries is blocked; with it off, that traffic goes over connection “{primary}”. Off by default. It may false-positive if the tunnel peer silently drops ICMP (many VPNs do), so leave it off unless you know the peer answers pings.")),
                "rules.suggestions.inbox.intro" => Some(("tui.settings.custom-suggestions-intro", "These addresses were pulled in by sites you route. Adding one sends it through connection “{secondary}” together with the site that needs it. Anything you leave alone keeps going through connection “{primary}”.")),
                "rules.overlaps.main-stays" => Some(("tui.settings.custom-overlaps-main-stays", "Addresses of connection “{primary}” inside this network stay on “{primary}” even when connection “{secondary}” is down. Leak protection does not block them.")),
                "rules.app-pins.tooltip" => Some(("tui.settings.custom-app-pins", "These are the addresses this application has been seen using, and they now travel through connection “{secondary}” for EVERY program on this computer — a route cannot be told which process it is for. An address another program starts using is given back to connection “{primary}” automatically.")),
                "tray.auto-rules.signal.http-path-reachability" => Some(("tui.settings.custom-signal-http", "an HTTPS request failed through connection “{primary}” and answered through “{secondary}”; review this exact name before adding a rule. The browser page has not been verified")),
                "tray.auto-rules.signal.shared-address-reachability" => Some(("tui.settings.custom-signal-shared", "an independent TLS check of this DNS name failed through connection “{primary}” and passed through “{secondary}”; its IP is shared, so the browser's destination is uncertain. Add it only if you need this site")),
                "tray.auto-rules.signal.app-main-link-blocked" => Some(("tui.settings.custom-signal-app-blocked", "most of the addresses it reached for through connection “{primary}” kept failing, and none of its traffic goes through “{secondary}” yet")),
                "tray.auto-rules.body-http-path" => Some(("tui.settings.custom-body-http", "An HTTPS request to these names failed through connection “{primary}” and answered through “{secondary}”. Review the names before adding a rule; this check does not verify the browser page.")),
                "dialog.merge.duplicates-hint" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-merge-duplicates", "Each of these was enabled on both connections, so the merge kept the copy from connection “{primary}” and switched the other one off. Pick a different connection if that is not what you meant — the other copy stays in your list, switched off.")),
                "rules.action.export-source-primary" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-export-primary", "Export only rules for connection “{primary}” to a file...")),
                "tray.auto-rules.title-blocked" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestions-title-blocked", "Sites connection “{primary}” will not carry")),
                "tray.auto-rules.title-app-blocked" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestions-title-app-blocked", "Programs connection “{primary}” will not carry")),
                "tray.auto-rules.title-mixed-blocked" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestions-title-mixed", "Not getting through connection “{primary}”")),
                "tray.auto-rules.body-mixed-blocked" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestions-body-mixed", "The programs and sites below keep failing through connection “{primary}”.")),
                "rules.action.export-source-secondary" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-export-secondary", "Export only rules for connection “{secondary}” to a file...")),
                "rules.suggestions.episode.reason.auto-probe-disabled" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestion-probe-disabled", "Automatic connection checks are off. Connection “{secondary}” has not been verified.")),
                "tray.auto-rules.body-shared-address" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestions-body-shared", "These DNS names passed the TLS check only through connection “{secondary}”. The shared address does not identify which site you opened. Review the names before adding a rule; page loading has not been verified.")),
                "rules.suggestions.episode.reason.primary-responds" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-primary-responds", "Connection “{primary}” answered the probe. This does not prove that the HTTPS page loaded.")),
                "rules.suggestions.inbox.sort-main-route" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-sort", "What connection “{primary}” cannot reach first")),
                "rules.suggestions.inbox.behavior-responds" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-responds", "connection “{primary}” reaches it")),
                "rules.suggestions.inbox.behavior-responds-refusing" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-refusing", "connection “{primary}” reaches this host; the linked site is marked as refusing addresses")),
                "rules.suggestions.inbox.behavior-stalls" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-stalls", "connections to it stall on connection “{primary}”")),
                "rules.suggestions.inbox.behavior-unknown" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-unknown", "not checked through connection “{primary}”")),
                "tray.auto-rules.signal.main-link-blocked" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-main-blocked", "connections to it kept failing through connection “{primary}” and none went through")),
                "tui.suggestions.help.check" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-help-check", "c: check the addresses through connection “{primary}”")),
                "tui.suggestions.help.toggles" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-help-toggles", "s: show or hide answered addresses; v: show or hide addresses connection “{primary}” handles")),
                "tui.suggestions.plain.check" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-plain-check", "c: check the addresses through connection “{primary}”")),
                "tui.suggestions.plain.toggles" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-plain-toggles", "s: show or hide answered addresses; v: show or hide addresses connection “{primary}” handles")),
                "rules.suggestions.episode.reason.default-secondary" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestion-default-secondary", "The default route already uses connection “{secondary}”.")),
                "rules.suggestions.episode.reason.secondary-unavailable" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestion-secondary-unavailable", "Connection “{secondary}” is unavailable.")),
                "rules.suggestions.episode.reason.secondary-failed" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestion-secondary-failed", "The site did not answer the check through connection “{secondary}”.")),
                "tray.auto-rules.reach.confirmed" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestion-reach-confirmed", "the connection check passed through “{secondary}”; page loading has not been verified")),
                "tray.auto-rules.reach.unconfirmed" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestion-reach-unconfirmed", "connection “{secondary}” may help")),
                "tray.auto-rules.reach.unreachable" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestion-reach-unreachable", "the connection check failed through “{secondary}” too")),
                "tui.suggestions.help.add" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestion-help-add", "a: add the chosen item to connection “{secondary}”")),
                "tui.suggestions.plain.add" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestion-plain-add", "a and an item number, for example a 2: add that item to connection “{secondary}”")),
                "settings.traffic.description" => Some(("tui.settings.custom-traffic-description", "How much traffic goes through connection “{secondary}” versus directly over connection “{primary}” — received and sent per adapter.")),
                "interfaces.role.exclusive-note" => Some(("tui.settings.custom-role-exclusive", "One adapter cannot be assigned to both “{primary}” and “{secondary}”: to use it for the other role, unassign its current one first.")),
                "settings.routing-behavior.mode.prefer-primary.description" => Some(("tui.settings.custom-mode-primary", "Only the sites, IPs and apps in your rules use connection “{secondary}”; all other traffic stays on connection “{primary}”. Routing uses IP addresses, so shared CDN sites or apps using DNS-over-HTTPS can sometimes use connection “{primary}”. Leak protection determines what happens while connection “{secondary}” is unavailable.")),
                "settings.routing-behavior.mode.prefer-secondary-when-available.description" => Some(("tui.settings.custom-mode-secondary", "All traffic goes through connection “{secondary}”; only exceptions in your rules use connection “{primary}”. Leak protection determines what happens while connection “{secondary}” is unavailable.")),
                "interfaces.role-explanation" => Some(("tui.settings.custom-role-explanation", "Connection “{primary}” is your usual internet. Connection “{secondary}” (for example, a VPN) carries what your rules send to it.")),
                "interfaces.fail-closed.banner-body" => Some(("tui.settings.custom-fail-closed-banner", "Connection “{secondary}” is unavailable. What your rules send through it is blocked and does not go through connection “{primary}”.")),
                "interfaces.secondary-absent.banner-body" => Some(("tui.settings.custom-secondary-absent", "The adapter assigned to connection “{secondary}” is currently unavailable. What your rules send through it is blocked and does not go through connection “{primary}”. Reconnect it or choose another adapter below.")),
                "interfaces.mode.prefer-primary" => Some(("tui.settings.custom-mode-primary-label", "Connection “{primary}” — selected sites through “{secondary}”")),
                "interfaces.mode.prefer-secondary-when-available" => Some(("tui.settings.custom-mode-secondary-label", "Connection “{secondary}” — exceptions through “{primary}”")),
                "dialog.first-run-wizard.site-notice-note" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-wizard-site-notice", "Even with the tray closed, NetRuleRouter tells you if a site you open does not work through connection “{primary}”. You can turn this off under Settings → Notifications.")),
                "interfaces.action.unassign-primary" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-unassign-primary", "Unassign adapter from connection “{primary}”")),
                "tui.interfaces.help-primary" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-help-primary", "p: assign the selected adapter to connection “{primary}” or remove it")),
                "dialog.first-run-wizard.primary-adapter-description" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-wizard-primary-description", "Your usual internet: it carries everything your rules do not send through connection “{secondary}”. Until it is chosen, your rules do not work.")),
                "dialog.first-run-wizard.finish-secondary-not-chosen" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-wizard-finish-secondary", "These starting rules use connection “{secondary}”. Turn on your VPN in TUN mode, refresh the list, and choose the connection. System proxy mode does not create a connection NetRuleRouter can route through.")),
                "dialog.first-run-wizard.finish-secondary-unavailable" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-wizard-finish-secondary-down", "These starting rules use connection “{secondary}”, but it is not connected. Turn on your VPN in TUN mode and refresh the list. System proxy mode is not a routable connection in this version.")),
                "dialog.first-run-wizard.other-countries-description" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-wizard-other-countries", "Use this if your region was detected incorrectly or sites from another country should use connection “{secondary}”.")),
                "interfaces.secondary.system-proxy-note" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-proxy-note", "A VPN in system proxy mode does not create a network connection NetRuleRouter can assign. To use the VPN for connection “{secondary}”, enable its TUN mode.")),
                "interfaces.secondary-absent.banner-title" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-secondary-absent-title", "Connection “{secondary}” is unavailable")),
                "interfaces.action.unassign-secondary" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-unassign-secondary", "Unassign adapter from connection “{secondary}”")),
                "tui.interfaces.help-secondary" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-help-secondary", "s: assign the selected adapter to connection “{secondary}” or remove it")),
                "diag.outage-blocks.title" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-outage-title", "Blocked while connection “{secondary}” was down")),
                "settings.routing.providers.note" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-providers-note", "Programs that keep working through connection “{primary}” while leak protection is on, such as your VPN client. Type a program's full path to add one.")),
                "settings.vpn-gateways.note" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-gateways-note", "Their servers can be reached through connection “{primary}” while leak protection is on, for the VPN's own connection only.")),
                "vpn-onboarding.multi-hint" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-vpn-multi", "Tick every program that's part of your VPN — for example a client together with its background service or command-line helper. All of them will keep working through connection “{primary}”.")),
                "vpn-onboarding.cleared-status" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-vpn-cleared", "No program is kept working through connection “{primary}” any more.")),
                "tui.help.status-confirm-primary" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-confirm-primary-help", "p: confirm the suggested adapter for connection “{primary}”; another one is chosen under Connections")),
                "tui.status.primary-suggestion-ambiguous" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-primary-ambiguous", "No single connection answers to that name now. Choose an adapter for connection “{primary}” under Connections.")),
                "settings.routing.dns-compatibility.check-secondary" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-dns-check-secondary", "Check connection “{secondary}”")),
                "settings.routing.dns-compatibility.verify-site" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-dns-verify-site", "Choose Check site and start a check for the affected host, then open or reload that host in the affected browser within a minute. A fresh browser connection through “{secondary}” can confirm recovery. Direct or reused connections may remain unverified; the site-check report is separate.")),
                "settings.routing.dns-compatibility.browser-instructions" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-dns-browser-instructions", "Chrome: open chrome://settings/security in Chrome. To use system DNS, turn off Use secure DNS. This may change how DNS requests are encrypted; check your system DNS settings. Edge: find Secure DNS in Settings. Firefox: Settings → Privacy & Security → DNS over HTTPS. If your organization controls this setting, contact its administrator; do not override its policy. Reload the affected site, then check again. Keep the rule for connection “{secondary}” and leak protection enabled.")),
                "settings.routing.dns-compatibility.reason.secondary-unavailable" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-dns-secondary-unavailable", "The required connection “{secondary}” is unavailable")),
                "tray.block-notice.action.route-to-secondary" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-block-route-action", "Through “{secondary}”")),
                "tray.block-notice.route-confirm.body" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-block-route-confirm-body", "Adds a rule that sends this address through connection “{secondary}” from now on. You can undo it later in Rules.")),
                "tui.help.status-block-route" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-block-route-help", "v: send the blocked site named under the state through connection “{secondary}”; you are asked first")),
                "notifications.forwarded-traffic.body" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-forwarded-body", "Choose what WSL, containers and virtual machines get when connection “{secondary}” goes down. Until you choose, they are protected like this computer.")),
                "settings.routing-behavior.include-subdomains.note" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-subdomains-note", "On by default: a rule for a site also covers that site's subdomains, so images and scripts from “cdn.example.com” go over the same connection as “example.com”. Applies to all your domain rules at once. It only catches subdomains of the SAME site — an IP-check served from a different provider (a third-party domain) still won't be covered — and it sends more traffic through connection “{secondary}”. Turn it off to match the exact domain only.")),
                "settings.routing-behavior.shared-ip.note" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-shared-ip-note", "Some sites (e.g. behind Cloudflare) share one IP with unrelated sites, and IP routing can't tell them apart. ‘Balanced’ routes such an IP through connection “{secondary}” only when your sites are the majority on it; ‘Cautious’ only when that IP carries most of your rules; ‘Aggressive’ always routes it (the others on it come along too). Truly separating two sites on one IP by name is not implemented in the current version.")),
                "settings.routing.doh-lockdown.note" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-doh-note", "Blocks known encrypted-DNS endpoints. A browser using strict encrypted DNS may stop resolving sites instead of switching to system DNS. Configure that browser to use system DNS; keep the rule for connection “{secondary}” in place.")),
                "notifications.traffic-carried.body-unnamed" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-traffic-carried-unnamed", "Another user of this computer signed in before you and sends all their traffic through their own connection (for example a VPN). On this computer that applies to everyone, so whatever your rules do not send through your connection “{secondary}” goes through it too. To avoid this, sign in before that user, or ask them to send only chosen sites there.")),
                "dialog.unroutable-secondary.effect-routing-primary" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-unroutable-primary-effect", "The service will not route through it: traffic your rules do not route keeps going the way the system sends it. For connection “{primary}”, choose an adapter that reaches the internet.")),
                "settings.routing-behavior.ip-routing-note" => Some(("tui.settings.custom-ip-routing-note", "Routing works by IP address. A website that checks and shows your IP (like <a href=\"https://2ip.ru\">2ip.ru</a> or <a href=\"https://whatismyipaddress.com\">whatismyipaddress.com</a>) can still display your provider's address: its measurement endpoint often lives on a different IP than the page itself, or a single IP is shared by several sites. If you use a general-purpose VPN for connection “{secondary}”, such a site can also keep showing your provider's IP and country when it is not one of your routed rules — that traffic goes over connection “{primary}”, while your routed sites still go through the VPN. This is a known limitation, not a routing failure. Per-site (per-hostname) steering on a shared IP is not supported yet.")),
                "tui.app-groups.intro" => Some(("tui.settings.custom-groups-intro", "A whole group of programs, or the machines of a hypervisor, can be sent through connection “{primary}” or “{secondary}” at once. Changes go to your rules list, where you review and apply them.")),
                "tui.app-groups.help.route" => Some(("tui.settings.custom-groups-help-route", "P sends the item through connection “{primary}”, S through “{secondary}”; Space switches between them")),
                "tui.app-groups.plain.route" => Some(("tui.settings.custom-groups-plain-route", "p and an item number, for example p 2: send that item through connection “{primary}”; s and a number: through “{secondary}”")),
                "diag.conn-trace.subtitle" => Some(("tui.settings.custom-trace-subtitle", "Recently observed outbound connections and which connection they actually left through (“{primary}” or “{secondary}”). Observation only — it never changes routing. The list refreshes while open and stays in memory only. Writing connections to the on-disk log remains an opt-in in Settings. Shows TCP/UDP connections; ping (ICMP) leaves no connection to observe.")),
                "diag.conn-trace.verdict-note" => Some(("tui.settings.custom-trace-verdict", "‘Blocked’ means some system filter, such as a firewall or antivirus, dropped the connection. ‘Blocked (NetRuleRouter)’ means NetRuleRouter stopped it: a deny rule, or leak protection while connection “{secondary}” is not working. Apart from that, NetRuleRouter does not block traffic on connection “{primary}”.")),
                "diag.conn-trace.leak-mismatch-tip" => Some(("tui.settings.custom-trace-mismatch", "Mismatch: this address belongs to a rule routed to connection “{secondary}”, but the connection was allowed out through “{primary}” — a leak indicator.")),
                "tui.rules.help.main-route" => Some(("tui.settings.custom-rules-help-check", "c: check whether connection “{primary}” reaches sites in rules for “{secondary}”; the answer shows beside each rule. Shift+O: next order — value, type, connection, check, as kept")),
                "tui.rules.plain.main-route" => Some(("tui.settings.custom-rules-plain-check", "c: check whether connection “{primary}” reaches sites in rules for “{secondary}”. O: list what it does not reach first, or back")),
                "app-groups.vm-note" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-groups-vm-note", "Virtual machine traffic goes over the connection chosen for its program. The default is connection “{primary}”. A machine's local networks (host-to-guest access) always keep working, whichever connection you pick.")),
                "rules.main-route.answered-tooltip" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-rules-answered", "Something answered at this address through connection “{primary}”. That does not mean the site works there — it may still refuse to serve you. Checked within the last half hour.")),
                "rules.main-route.silent-tooltip" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-rules-silent", "Nothing answered at this address through connection “{primary}”, so this rule is doing real work. Checked within the last half hour.")),
                "rules.main-route.unclear-tooltip" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-rules-unclear", "The check could not be made: connection “{primary}” has no address right now, or the attempt failed to start. Try again later.")),
                "rules.sort.by-main-route" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-rules-sort-check", "Connection “{primary}” check")),
                "tui.app-groups.help.pin" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-groups-help-pin", "In the machines, A sends all traffic of the chosen VirtualBox NAT adapter through connection “{secondary}”, F lets it follow the rules again")),
                "tui.app-groups.plain.pin" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-groups-plain-pin", "when machines are shown, a and an adapter number: send all of its traffic through connection “{secondary}”; f and a number: let it follow the rules again; p or s alone: the hypervisor's connection")),
                "tui.trace.help-outage" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-trace-help-outage", "o: what was blocked while connection “{secondary}” was down")),
                "diag.outage-blocks.intro" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-outage-intro", "These connection attempts were blocked because connection “{secondary}” required by your rules was unavailable. The list stays available after it returns. Names marked ‘did not resolve’ got no address during the outage, so no connection was made.")),
                "diag.outage-blocks.no-episode" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-outage-no-episode", "Connection “{secondary}” has not been down since the service started.")),
                "rules.empty.body" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-rules-empty", "Add your first rule to send the sites you choose through connection “{secondary}”.")),
                "rules.application-routing-note" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-app-routing", "Sends everything this program connects to through connection “{secondary}”. NetRuleRouter learns where the program goes as it connects, so the rule fills in over time. Enter the program's file name, e.g. chrome.exe.")),
                "rules.application-routing-note-linux" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-app-routing-linux", "NetRuleRouter learns this program's destinations for connection “{secondary}” by watching its connections. The first connection may use the primary connection before its destination is learned; short connections may not be observed. Enter the process name, e.g. browser.")),
                "rules.main-route.nothing-to-check" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-rules-nothing-to-check", "There are no address rules on connection “{secondary}” to check.")),
                "notifications.unassigned-tunnel.title" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-unassigned-title", "Connection “{secondary}” is not chosen")),
                "notifications.additional-moved.title" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-moved-title", "Connection “{secondary}” moved")),
                "tray.external-address.title" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-external-address-title", "Connection “{secondary}” is up")),
                "status.protection.blanket-block-not-armed" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-block-not-armed", "Leak protection ‘Everything’ is not in force yet: the address of connection “{secondary}” is unknown, and blocking everything without it would cut that connection too. Traffic outside your rules is not blocked.")),
                "settings.routing.kill-switch.block-all-active-banner" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-block-all-active", "Leak protection is holding all traffic: connection “{secondary}” cannot be found (down, not started, or reinstalled under a new ID). The internet waits until it returns; reconnect the VPN or assign the adapter again.")),
                "status.policy-inactive-no-adapter" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-policy-no-adapter", "The service is running, but your rules are not working: connection “{secondary}” is not chosen yet, so there is nowhere to send them. Choose one in Connections.")),
                "status.policy-inactive-kill-switch-blocking" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-policy-blocking", "Leak protection is on and connection “{secondary}” is not chosen, so everything your rules send there is being blocked. Choose one in Connections, or turn leak protection off.")),
                "dialog.leak-holds-now.title" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-leak-holds-title", "Connection “{secondary}” is unavailable")),
                "dialog.leak-holds-now.body" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-leak-holds-body", "With leak protection set to Everything, traffic is held right away: the internet stops until connection “{secondary}” returns.")),
                "dialog.unroutable-secondary.body-kill-switch" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-unroutable-selected", "It is currently chosen as connection “{secondary}”.")),
                "dialog.first-run-wizard.primary-file-label" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-primary-file-label", "Connection “{primary}”:")),
                "dialog.first-run-wizard.secondary-file-label" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-secondary-file-label", "Connection “{secondary}”:")),
                "settings.routing.primary-probe.auto" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-primary-probe", "Check connection “{primary}” for new suggestions automatically")),
                "settings.routing.kill-switch.shared-strict-label" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-shared-strict-label", "Strict: no exceptions while connection “{secondary}” is down (some ordinary sites may stop opening)")),
                "settings.routing.fake-ip-instant-rst.label" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-instant-rst", "Instant reset when connection “{secondary}” is unavailable")),
                "settings.routing.liveness-window.label" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-liveness-label", "Liveness window for connection “{secondary}”")),
                "settings.routing.forwarded-traffic.choice" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-forwarded-choice", "When connection “{secondary}” is down")),
                "settings.routing.forwarded-traffic.description" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-forwarded-description", "Programs in WSL, containers and virtual machines reach the internet through this computer, yet leak protection does not see them on its own. Choose what they get while connection “{secondary}” is down.")),
                "settings.routing.vpn-client.external-address-auto" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-external-address-auto", "Check the external address each time connection “{secondary}” comes up")),
                "settings.routing.vpn-client.external-address-auto-note" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-external-address-auto-note", "Once per connection, asks a public address server through connection “{secondary}” which address the internet sees, and shows it in a notice and under Connections. On by default: it costs a couple of tiny requests through your VPN. The ‘Check external address’ button works either way.")),
                "settings.diagnostics.routing-stop.persist.label" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-routing-persist", "Keep rule routes on connection “{secondary}” after pause/stop (route persistence, not leak protection)")),
                _ => None,
            };
            if let Some((id, fallback)) = template {
                let labels = [
                    ("primary", "label.primary", "Main", &self.route_labels[0]),
                    (
                        "secondary",
                        "label.secondary",
                        "Additional",
                        &self.route_labels[1],
                    ),
                ];
                let args = labels
                    .into_iter()
                    .map(|(name, locale, default, value)| {
                        let label = if value.is_empty() {
                            translate_or(&self.map, locale, default)
                        } else {
                            value.clone()
                        };
                        (
                            name.to_owned(),
                            nrr_shared::display_text::display_text(&label).into_owned(),
                        )
                    })
                    .collect();
                return nrr_client_logic::placeholders::format_log_line(
                    &translate_or(&self.map, id, fallback),
                    fallback,
                    &args,
                    &[] as &[String],
                );
            }
        }
        let template = match id {
            "notifications.enforcement.primary-down.title" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-primary-down-title", "Connection “{primary}” is not up")),
            "notifications.enforcement.secondary-down.title" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-secondary-down-title", "Connection “{secondary}” is not up")),
            "notifications.enforcement.no-primary.title" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-primary-missing-title", "Connection “{primary}” is not set")),
            "notifications.enforcement.primary-no-way-out.title" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-primary-no-internet-title", "Connection “{primary}” has no way to the internet")),
            "notifications.link-keeps-dropping.title-primary" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-primary-drops-title", "Connection “{primary}” keeps dropping")),
            "notifications.link-keeps-dropping.title-secondary" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-secondary-drops-title", "Connection “{secondary}” keeps dropping")),
            "dialog.unroutable-secondary.body-assign" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-assign-secondary", "You are about to assign it as connection “{secondary}”.")),
            "dialog.unroutable-secondary.body-assign-primary" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-assign-primary", "You are about to assign it as connection “{primary}”.")),
            "dialog.unroutable-secondary.effect-routing" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-secondary-unroutable", "Rules that point at connection “{secondary}” will not be routed through it.")),
            "dialog.leak-holds-now.role-body" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-secondary-holds", "Leak protection is set to Everything. Without an available connection “{secondary}”, traffic is held right away: the internet stops until that connection is available again.")),
            "settings.traffic.through-primary" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-traffic-primary", "Through connection “{primary}”")),
            "settings.traffic.through-secondary" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-traffic-secondary", "Through connection “{secondary}”")),
            "notifications.enforcement.no-primary.body" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-no-primary-body", "Without connection “{primary}” there is nowhere to send traffic your rules do not route, so the rules are not being applied.")),
            "notifications.enforcement.secondary-down.body-off" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-secondary-down-off", "Sites your rules send there go over connection “{primary}” until it comes back: leak protection is off. Start the connection, or turn leak protection on to hold them instead.")),
            "notifications.enforcement.secondary-down.body-everything" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-secondary-down-everything", "The internet waits until it comes back, except your local network and what your rules send over connection “{primary}” — that is the protection doing its job, not a fault. Start the connection.")),
            "dialog.first-run-wizard.primary-adapter-assigned" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-primary-assigned", "Connection “{primary}”: {name}. You can change it later in Connections.")),
            "dialog.first-run-wizard.secondary-adapter-assigned" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-secondary-assigned", "Connection “{secondary}”: {name}. You can change it later in Connections.")),
            "dialog.first-run-wizard.secondary-adapter-assigned-down" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-secondary-assigned-down", "Connection “{secondary}”: {name} — chosen, not connected yet. Your rules use it as soon as it connects. You can change it later in Connections.")),
            _ => None,
        };
        if let Some((id, fallback)) = template {
            let text = translate_or(&self.map, id, fallback);
            let (placeholder, label) = if text.contains("{primary}") {
                ("{primary}", &self.route_labels[0])
            } else {
                ("{secondary}", &self.route_labels[1])
            };
            return text.replace(placeholder, &nrr_shared::display_text::display_text(label));
        }
        let label = match id {
            "label.primary"
            | "interfaces.role.primary"
            | "diag.explain.route.primary"
            | "app-groups.route-locked"
            | "rules.column.main-route" => Some(&self.route_labels[0]),
            "label.secondary"
            | "label.secondary-choice"
            | "interfaces.role.secondary"
            | "diag.explain.route.secondary" => Some(&self.route_labels[1]),
            _ => None,
        };
        if let Some(label) = label.filter(|label| !label.is_empty()) {
            return nrr_shared::display_text::display_text(label).into_owned();
        }
        translate_or(&self.map, id, fallback)
    }

    pub(crate) fn follow_route_labels(&mut self, app: &crate::state::AppState) -> bool {
        let Some(path) = app.rules.settings_file.as_deref() else {
            return false;
        };
        let Ok(settings) = crate::screens::rules::own_settings::read(path) else {
            return false;
        };
        let labels = [
            settings.route_primary_label().unwrap_or("").to_owned(),
            settings.route_secondary_label().unwrap_or("").to_owned(),
        ];
        if labels == self.route_labels {
            return false;
        }
        self.route_labels = labels;
        true
    }

    /// A key built from a service slug (`diag.conn-trace.egress.<slug>`), the
    /// GUI's own family; `fallback` where no locale has the text.
    pub fn dynamic(&self, id: &str, fallback: &str) -> String {
        self.resolve(id, fallback)
    }

    /// "{count} noun" in the form the language's plural rule asks for; a form
    /// the file lacks falls back to `other`, then to the English text.
    pub fn counted(&self, plural: Plural, count: usize) -> String {
        use nrr_client_logic::placeholders::{plural_category, PluralRule};
        let rule =
            PluralRule::from_slug(&translate_or(&self.map, "label.plural-rule", "one-other"));
        let n = i64::try_from(count).unwrap_or(i64::MAX);
        let form = plural_category(rule, n).as_str();
        let fallback = if count == 1 { plural.one } else { plural.other };
        let other = translate_or(&self.map, &format!("{}other", plural.stem), fallback);
        let text = translate_or(&self.map, &format!("{}{form}", plural.stem), &other);
        nrr_client_logic::placeholders::fill_placeholders(&text, [("count", count.to_string())])
    }

    /// Format the trace's Qt-style first argument without rescanning a user name.
    pub(crate) fn fill_qt_first(&self, key: Key, value: &str) -> String {
        if key.id == "diag.conn-trace.learned-route" && !self.route_labels[1].is_empty() {
            return self.fill(key, &[("time", value)]);
        }
        self.get(key)
            .replace("%1", &nrr_shared::display_text::display_text(value))
    }

    /// The text with each `{name}` filled.
    pub fn fill<V: AsRef<str>>(&self, key: Key, values: &[(&str, V)]) -> String {
        let named = match key.id {
            "diag.outage-blocks.episode-active" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-outage-active", "Connection “{secondary}” has been down since {since}.")),
            "rules.overlaps.duplicate" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-overlap-duplicate", "{winner} is set on both connections. It goes over {winner_route}: on a tie connection “{primary}” wins.")),
            "rules.main-route.check-started" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-rule-check-started", "Checking {count} addresses over connection “{primary}”...")),
            "rules.main-route.check-progress" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-rule-check-progress", "Checking addresses over connection “{primary}”: {done} of {total}...")),
            "rules.main-route.check-done" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-rule-check-done", "Check of connection “{primary}” finished: reaches {answered}, does not reach {silent}, not checked {other}.")),
            "vpn-onboarding.kernel-tunnel-assign" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-kernel-tunnel", "Kernel tunnel {name} — assign adapter {interface} as connection “{secondary}”")),
            "tray.auto-rules.body-app-own-resolver" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-own-resolver", "{name} looks up site names on its own, so rules by site name do not apply to it. A rule for the program sends all of its connections over connection “{secondary}”.")),
            "rules.suggestions.inbox.show-served-by-main-link" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-show-served", "Show ones connection “{primary}” already handles ({n})")),
            "rules.suggestions.inbox.empty-served-by-main-link" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-empty-served", "These {n} hosts have answered through connection “{primary}” and are hidden from pending work. A connection response does not certify the browser page. Check the specific site if it still fails; the report distinguishes HTTP refusals from connection failures.")),
            "rules.suggestions.inbox.reach-app" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-suggestion-reach-app", "The rule sends every connection of {app} through connection “{secondary}”.")),
            "tray.auto-rules.body-blocked" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-body-blocked", "Connections to {name} keep failing through connection “{primary}”.")),
            "tray.auto-rules.body-app-blocked" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-body-app-blocked", "Most connections of {name} fail through connection “{primary}”.")),
            "status.main-route-check-started" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggestion-check-started", "Checking {count} addresses through connection “{primary}”...")),
            "vpn-onboarding.confirmed-status" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-vpn-confirmed", "NetRuleRouter will keep {name} working through connection “{primary}” while leak protection is on.")),
            "settings.routing.providers.removed" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-provider-removed", "{name} was removed. Leak protection no longer keeps it working through connection “{primary}”.")),
            "settings.routing.dns-compatibility.secondary-state" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-dns-secondary-state", "Connection “{secondary}”: {state}. This does not establish which connection a particular program requires.")),
            "notifications.vpn-client-offer.body" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-vpn-offer-body", "Looks like your VPN is {name}. Use it as your VPN client, so it keeps working through connection “{primary}” while leak protection is on? Programs: {apps}")),
            "notifications.vpn-gateway-trust.body" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-vpn-gateway-body", "Leak protection stopped a VPN from reaching its server {address} through connection “{primary}”. Allow it and that VPN connects while leak protection is on; nothing else is let through to that address.")),
            "notifications.vpn-gateway-trust.body-program" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-vpn-gateway-program", "Leak protection stopped {name} from reaching the VPN server {address} through connection “{primary}”. Allow it and that VPN connects while leak protection is on; nothing else is let through to that address.")),
            "diag.conn-trace.learned-route" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-trace-learned", "First connection held at {time} while the address was being learned, then sent through connection “{secondary}”")),
            "tui.status.block-route-offer" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-block-route-offer", "{name} was blocked. v: send it through connection “{secondary}”.")),
            "tray.block-notice.route-confirm.title" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-block-route-confirm-title", "Send {name} through connection “{secondary}” (e.g. VPN)?")),
            "tui.status.block-route-done" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-block-route-done", "{name} now goes through connection “{secondary}”. You can undo it in Rules.")),
            "tui.status.block-route-already" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-block-route-already", "{name} already goes through connection “{secondary}”; nothing was added.")),
            "tui.status.block-route-failed" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-block-route-failed", "Could not send {name} through connection “{secondary}”: {error}")),
            "settings.routing.local-networks.kind-main-link" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-local-network-main", "connection “{primary}”: {name}")),
            "notifications.traffic-carried.body" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-traffic-carried", "Another user of this computer signed in before you and sends all their traffic through “{link}”. On this computer that applies to everyone, so whatever your rules do not send through your connection “{secondary}” goes through “{link}” too. To avoid this, sign in before that user, or ask them to send only chosen sites there.")),
            "notifications.host-unreachable.body" if self.route_labels.iter().any(|label| !label.is_empty()) => Some(("tui.settings.custom-host-unreachable", "{host} did not answer through connection “{primary}” or “{secondary}”, so moving it would not help and nothing was offered. The problem is most likely on the site's side.")),
            "tray.external-address.body" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-external-address", "External address of connection “{secondary}”: {address}")),
            "notifications.unassigned-tunnel.body" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-unassigned-body", "{adapter} is up, but connection “{secondary}” is not chosen — so the sites your rules send there will not open.")),
            "notifications.additional-moved.body" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-moved-body", "Your VPN came up on {adapter}, so connection “{secondary}” now uses it and your rules go through it. The choice is saved.")),
            "notifications.vpn-client-trust.tui-done" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-vpn-trust-done", "{count} program(s) confirmed as your VPN; leak protection keeps them working through connection “{primary}”.")),
            "notifications.enforcement.no-policy.suggest-title" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-suggest-title", "Confirm connection “{primary}”: {name}")),
            "dialog.first-run-wizard.secondary-adapter-vpn-hint" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-vpn-hint", "{name} looks like your VPN. We recommend assigning it to connection “{secondary}”: choose it above and press the assign action.")),
            "dialog.first-run-wizard.review-primary" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-review-primary", "Connection “{primary}”: {name}")),
            "dialog.first-run-wizard.review-secondary" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-review-secondary", "Connection “{secondary}”: {name}")),
            "dialog.first-run-wizard.primary-adapter-assigned" if !self.route_labels[0].is_empty() => Some(("tui.settings.custom-primary-assigned", "Connection “{primary}”: {name}. You can change it later in Connections.")),
            "dialog.first-run-wizard.secondary-adapter-assigned" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-secondary-assigned", "Connection “{secondary}”: {name}. You can change it later in Connections.")),
            "dialog.first-run-wizard.secondary-adapter-assigned-down" if !self.route_labels[1].is_empty() => Some(("tui.settings.custom-secondary-assigned-down", "Connection “{secondary}”: {name} — chosen, not connected yet. Your rules use it as soon as it connects. You can change it later in Connections.")),
            _ => None,
        };
        if let Some((id, fallback)) = named {
            let mut args: BTreeMap<String, String> = values
                .iter()
                .map(|(name, value)| {
                    let name = if key.id == "rules.overlaps.duplicate" && *name == "winner-route" {
                        "winner_route"
                    } else {
                        name
                    };
                    (name.to_string(), value.as_ref().to_owned())
                })
                .collect();
            args.insert(
                "primary".into(),
                if self.route_labels[0].is_empty() {
                    translate_or(&self.map, "label.primary", "Main")
                } else {
                    self.route_labels[0].clone()
                },
            );
            args.insert(
                "secondary".into(),
                if self.route_labels[1].is_empty() {
                    translate_or(&self.map, "label.secondary", "Additional")
                } else {
                    self.route_labels[1].clone()
                },
            );
            let template = translate_or(&self.map, id, fallback);
            return nrr_client_logic::placeholders::format_log_line(
                &template,
                fallback,
                &args,
                &[] as &[String],
            );
        }
        nrr_client_logic::placeholders::fill_placeholders(
            &self.get(key),
            values.iter().map(|(name, value)| (*name, value.as_ref())),
        )
    }
}

/// The language to run in. A candidate is tried as written, then by its base
/// language (`ru-RU` → `ru`); one this build does not translate is skipped, so
/// the walk goes on to the next candidate rather than widening it.
pub fn choose_language(
    explicit: Option<&str>,
    system_candidates: &[String],
    available: &[String],
) -> String {
    explicit
        .into_iter()
        .chain(system_candidates.iter().map(String::as_str))
        .find_map(|candidate| translated(candidate, available))
        .unwrap_or_else(|| "en".to_string())
}

fn translated(candidate: &str, available: &[String]) -> Option<String> {
    // `en_US.UTF-8@euro` → `en-us`.
    let tag = candidate
        .split(['.', '@'])
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .replace('_', "-");
    if tag.is_empty() || tag == "c" || tag == "posix" {
        return None;
    }
    let base = tag.split('-').next().unwrap_or_default();
    let found = [tag.as_str(), base]
        .into_iter()
        .find(|id| available.iter().any(|a| a == id))
        .map(str::to_string);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn customized_connections_are_not_misidentified_in_protection_and_routing_explanations() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            let both = [
                "notifications.enforcement.no-policy.body",
                "notifications.enforcement.primary-down.body",
                "settings.routing.leak-protection.note-off",
                "settings.routing.leak-protection.note-sites",
                "settings.routing.leak-protection.note-everything",
                "settings.routing-behavior.mode.prefer-primary.description",
                "settings.routing-behavior.mode.prefer-secondary-when-available.description",
                "interfaces.role-explanation",
                "interfaces.fail-closed.banner-body",
                "interfaces.secondary-absent.banner-body",
                "interfaces.mode.prefer-primary",
                "interfaces.mode.prefer-secondary-when-available",
                "settings.routing.kill-switch.allow-dns-note",
                "settings.routing.kill-switch.shared-strict-note",
                "settings.routing.dns-via-secondary.note",
            ];
            let originals: Vec<_> = both.iter().map(|id| texts.get(key(id, ""))).collect();
            texts.route_labels = ["Home{secondary}".into(), "VPN{name}".into()];
            for id in both {
                let actual = texts.get(key(id, ""));
                assert!(
                    actual.contains("Home{secondary}") && actual.contains("VPN{name}"),
                    "{language}: {id}: {actual}"
                );
            }
            for id in [
                "notifications.enforcement.primary-no-way-out.body",
                "notifications.enforcement.secondary-down.body",
                "dialog.first-run-wizard.secondary-adapter-deferred",
                "dialog.first-run-wizard.review-no-primary",
                "dialog.leak-holds-now.effect",
                "settings.routing.kill-switch.allow-dns-label",
            ] {
                let actual = texts.get(key(id, ""));
                assert!(
                    actual.contains("Home{secondary}"),
                    "{language}: {id}: {actual}"
                );
            }
            texts.route_labels[1].clear();
            let partial = texts.get(key("settings.routing.leak-protection.note-off", ""));
            assert!(partial.contains("Home{secondary}"), "{language}: {partial}");
            assert!(
                partial.contains(&texts.get(key("label.secondary", "Additional"))),
                "{language}: {partial}"
            );
            texts.route_labels = Default::default();
            for (id, original) in both.iter().zip(originals) {
                assert_eq!(texts.get(key(id, "")), original, "{language}: {id}");
            }
        }
    }

    #[test]
    fn wizard_and_connection_warnings_use_the_users_connection_names() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            let primary = [
                "dialog.first-run-wizard.site-notice-note",
                "interfaces.action.unassign-primary",
                "tui.interfaces.help-primary",
            ];
            let secondary = [
                "dialog.first-run-wizard.primary-adapter-description",
                "dialog.first-run-wizard.finish-secondary-not-chosen",
                "dialog.first-run-wizard.finish-secondary-unavailable",
                "dialog.first-run-wizard.other-countries-description",
                "interfaces.secondary.system-proxy-note",
                "interfaces.secondary-absent.banner-title",
                "interfaces.action.unassign-secondary",
                "tui.interfaces.help-secondary",
            ];
            let originals: Vec<_> = primary
                .iter()
                .chain(secondary.iter())
                .map(|id| texts.get(key(id, "")))
                .collect();
            texts.route_labels = ["Home{secondary}".into(), "VPN{name}".into()];
            for id in primary {
                assert!(
                    texts.get(key(id, "")).contains("Home{secondary}"),
                    "{language}: {id}"
                );
            }
            for id in secondary {
                assert!(
                    texts.get(key(id, "")).contains("VPN{name}"),
                    "{language}: {id}"
                );
            }
            texts.route_labels = Default::default();
            for (id, original) in primary.iter().chain(secondary.iter()).zip(originals) {
                assert_eq!(texts.get(key(id, "")), original, "{language}: {id}");
            }
        }
    }

    #[test]
    fn suggested_adapter_names_do_not_replace_placeholders_inside_connection_names() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home{name}".into(), "VPN{name}".into()];
            for (id, expected) in [
                (
                    "notifications.enforcement.no-policy.suggest-title",
                    "Home{name}",
                ),
                (
                    "dialog.first-run-wizard.secondary-adapter-vpn-hint",
                    "VPN{name}",
                ),
            ] {
                let actual = texts.fill(key(id, "{name}"), &[("name", "Ethernet")]);
                assert!(
                    actual.contains(expected) && actual.contains("Ethernet"),
                    "{language}: {id}: {actual}"
                );
            }
            assert!(texts
                .get(key("notifications.enforcement.no-policy.suggest-body", ""))
                .contains("VPN{name}"));
        }
    }

    #[test]
    fn secondary_connection_name_is_used_in_security_status_and_notifications() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            let keys = [
                "diag.outage-blocks.title",
                "notifications.forwarded-traffic.body",
                "notifications.unassigned-tunnel.title",
                "notifications.additional-moved.title",
                "status.protection.blanket-block-not-armed",
                "settings.routing.kill-switch.block-all-active-banner",
                "status.policy-inactive-no-adapter",
                "status.policy-inactive-kill-switch-blocking",
                "dialog.leak-holds-now.title",
                "dialog.leak-holds-now.body",
                "dialog.unroutable-secondary.body-kill-switch",
            ];
            let defaults: Vec<_> = keys.iter().map(|id| texts.get(key(id, ""))).collect();
            texts.route_labels[1] = "VPN{name}".into();
            for id in keys {
                assert!(
                    texts.get(key(id, "")).contains("VPN{name}"),
                    "{language}: {id}"
                );
            }
            texts.route_labels[1].clear();
            for (id, original) in keys.iter().zip(defaults) {
                assert_eq!(texts.get(key(id, "")), original, "{language}: {id}");
            }
        }
    }

    #[test]
    fn notification_parameters_cannot_replace_placeholders_inside_custom_connection_names() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home{host}".into(), "VPN{adapter}".into()];
            for (id, parameter, value, expected) in [
                (
                    "notifications.host-unreachable.body",
                    "host",
                    "example.test",
                    "Home{host}",
                ),
                (
                    "tray.external-address.body",
                    "address",
                    "192.0.2.1",
                    "VPN{adapter}",
                ),
                (
                    "notifications.unassigned-tunnel.body",
                    "adapter",
                    "Tunnel",
                    "VPN{adapter}",
                ),
                (
                    "notifications.additional-moved.body",
                    "adapter",
                    "Tunnel",
                    "VPN{adapter}",
                ),
                (
                    "notifications.vpn-client-trust.tui-done",
                    "count",
                    "2",
                    "Home{host}",
                ),
            ] {
                let actual = texts.fill(key(id, ""), &[(parameter, value)]);
                assert!(
                    actual.contains(expected) && actual.contains(value),
                    "{language}: {id}: {actual}"
                );
            }
            assert!(texts
                .get(key("tray.external-address.title", ""))
                .contains("VPN{adapter}"));
            let network = texts.fill(
                key("settings.routing.local-networks.kind-main-link", "{name}"),
                &[("name", "Ethernet")],
            );
            assert!(
                network.contains("Home{host}") && network.contains("Ethernet"),
                "{language}: {network}"
            );
            texts.route_labels[1].clear();
            let partial = texts.fill(
                key("notifications.host-unreachable.body", "{host}"),
                &[("host", "example.test")],
            );
            assert!(
                partial.contains("Home{host}")
                    && partial.contains(&texts.get(key("label.secondary", "Additional"))),
                "{language}: {partial}"
            );
        }
    }

    #[test]
    fn connection_names_remain_consistent_in_liveness_traffic_and_multi_user_warnings() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home{link}".into(), "VPN{link}".into()];
            for id in [
                "settings.routing.liveness-window.note",
                "settings.traffic.description",
                "interfaces.role.exclusive-note",
            ] {
                let actual = texts.get(key(id, ""));
                assert!(
                    actual.contains("Home{link}") && actual.contains("VPN{link}"),
                    "{language}: {id}: {actual}"
                );
            }
            let actual = texts.fill(
                key("notifications.traffic-carried.body", "{link}"),
                &[("link", "Other user")],
            );
            assert!(
                actual.contains("VPN{link}") && actual.contains("Other user"),
                "{language}: {actual}"
            );
        }
    }

    #[test]
    fn user_connection_names_are_used_in_static_controls_and_wizard_file_labels() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home".into(), "Work VPN".into()];
            for id in [
                "dialog.first-run-wizard.primary-file-label",
                "settings.routing.primary-probe.auto",
            ] {
                assert!(texts.get(key(id, "")).contains("Home"), "{language}: {id}");
            }
            for id in [
                "dialog.first-run-wizard.secondary-file-label",
                "settings.routing.kill-switch.shared-strict-label",
                "settings.routing.fake-ip-instant-rst.label",
                "settings.routing.liveness-window.label",
                "settings.routing.forwarded-traffic.choice",
                "settings.routing.forwarded-traffic.description",
                "settings.routing.vpn-client.external-address-auto",
                "settings.routing.vpn-client.external-address-auto-note",
                "settings.diagnostics.routing-stop.persist.label",
            ] {
                assert!(
                    texts.get(key(id, "")).contains("Work VPN"),
                    "{language}: {id}"
                );
            }
        }
    }

    #[test]
    fn search_finds_the_same_user_connection_name_shown_in_the_setting() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            let id = "settings.routing.kill-switch.allow-dns-label";
            let fallback = "While held, look up names on the main connection";
            let default = texts.dynamic(id, fallback);
            texts.route_labels[0] = "Home{secondary}".into();
            let title = texts.dynamic(id, fallback);
            assert!(title.contains("Home{secondary}"), "{language}: {title}");
            let entry = nrr_client_logic::search_navigation::SearchEntry::new(
                "setting.test",
                &title,
                "",
                "",
                &[],
            );
            assert_eq!(
                nrr_client_logic::search_navigation::rank("Home{secondary}", &[entry]).len(),
                1,
                "{language}"
            );
            texts.route_labels[0].clear();
            assert_eq!(texts.dynamic(id, fallback), default, "{language}");
        }
    }

    #[test]
    fn tui_catalog_route_templates_follow_shared_connection_vectors() {
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../core/client-logic/tests/vectors/search_route_templates.json"
        ))
        .expect("route template vectors");
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            for case in cases.as_array().expect("cases") {
                let id = case["key"].as_str().expect("key");
                let template = format!(
                    "tui.settings.{}",
                    case["template"].as_str().expect("template")
                );
                let when = case["when"].as_str().expect("condition");
                for (primary, secondary) in [
                    ("", ""),
                    ("Home{secondary}", ""),
                    ("", "VPN{name}"),
                    ("Home{secondary}", "VPN{name}"),
                ] {
                    texts.route_labels = [primary.into(), secondary.into()];
                    let expected = match when {
                        "primary" => !primary.is_empty(),
                        "secondary" => !secondary.is_empty(),
                        "either" => !primary.is_empty() || !secondary.is_empty(),
                        _ => panic!("invalid condition {when}"),
                    };
                    let actual = texts.dynamic(id, "");
                    if expected {
                        let args = BTreeMap::from([
                            (
                                "primary".to_string(),
                                if primary.is_empty() {
                                    translate_or(&texts.map, "label.primary", "Main")
                                } else {
                                    primary.to_owned()
                                },
                            ),
                            (
                                "secondary".to_string(),
                                if secondary.is_empty() {
                                    translate_or(&texts.map, "label.secondary", "Additional")
                                } else {
                                    secondary.to_owned()
                                },
                            ),
                        ]);
                        let localized = translate_or(&texts.map, &template, "");
                        assert!(!localized.is_empty(), "missing {language}: {template}");
                        assert_eq!(
                            actual,
                            nrr_client_logic::placeholders::format_log_line(
                                &localized,
                                "",
                                &args,
                                &[] as &[String]
                            ),
                            "{language}: {id}"
                        );
                    } else {
                        assert_eq!(actual, translate_or(&texts.map, id, ""), "{language}: {id}");
                    }
                }
            }
        }
    }

    #[test]
    fn custom_names_are_used_in_security_and_dns_help() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home".into(), "Work VPN".into()];
            for id in [
                "settings.routing-behavior.include-subdomains.note",
                "settings.routing-behavior.shared-ip.note",
                "settings.routing.doh-lockdown.note",
                "notifications.traffic-carried.body-unnamed",
            ] {
                let actual = texts.get(key(id, ""));
                assert!(actual.contains("Work VPN"), "{language}: {id}: {actual}");
            }
            let warning = texts.get(key(
                "dialog.unroutable-secondary.effect-routing-primary",
                "",
            ));
            assert!(warning.contains("Home"), "{language}: {warning}");
            let note = texts.get(key("settings.routing-behavior.ip-routing-note", ""));
            assert!(
                note.contains("Home") && note.contains("Work VPN"),
                "{language}: {note}"
            );
        }
    }

    #[test]
    fn connection_name_is_consistent_when_offering_a_route_for_a_blocked_site() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels[1] = "VPN{name}".into();
            for id in [
                "tui.status.block-route-offer",
                "tray.block-notice.route-confirm.title",
                "tui.status.block-route-done",
                "tui.status.block-route-already",
                "tui.status.block-route-failed",
            ] {
                let actual = texts.fill(
                    key(id, ""),
                    &[("name", "example.test"), ("error", "failed")],
                );
                assert!(
                    actual.contains("VPN{name}") && actual.contains("example.test"),
                    "{language}: {id}: {actual}"
                );
            }
            assert!(texts
                .get(key("tray.block-notice.action.route-to-secondary", ""))
                .contains("VPN{name}"));
            assert!(texts
                .get(key("tray.block-notice.route-confirm.body", ""))
                .contains("VPN{name}"));
        }
    }

    #[test]
    fn configured_names_are_used_in_app_groups_diagnostics_and_rule_checks() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home".into(), "Work VPN".into()];
            for id in [
                "tui.app-groups.intro",
                "tui.app-groups.help.route",
                "tui.app-groups.plain.route",
                "diag.conn-trace.subtitle",
                "diag.conn-trace.verdict-note",
                "diag.conn-trace.leak-mismatch-tip",
                "tui.rules.help.main-route",
                "tui.rules.plain.main-route",
            ] {
                let actual = texts.get(key(id, ""));
                assert!(
                    actual.contains("Home") && actual.contains("Work VPN"),
                    "{language}: {id}: {actual}"
                );
            }
            for id in [
                "app-groups.vm-note",
                "app-groups.route-locked",
                "rules.main-route.answered-tooltip",
                "rules.main-route.silent-tooltip",
                "rules.main-route.unclear-tooltip",
                "rules.sort.by-main-route",
            ] {
                let actual = texts.get(key(id, ""));
                assert!(actual.contains("Home"), "{language}: {id}: {actual}");
            }
            for id in [
                "tui.app-groups.help.pin",
                "tui.app-groups.plain.pin",
                "tui.trace.help-outage",
                "diag.outage-blocks.intro",
                "diag.outage-blocks.no-episode",
                "rules.empty.body",
                "rules.application-routing-note",
                "rules.application-routing-note-linux",
                "rules.main-route.nothing-to-check",
            ] {
                let actual = texts.get(key(id, ""));
                assert!(actual.contains("Work VPN"), "{language}: {id}: {actual}");
            }
        }
    }

    #[test]
    fn tracing_a_learned_route_keeps_percent_placeholders_inside_user_names() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels[1] = "VPN%1".into();
            let actual = texts.fill_qt_first(
                key(
                    "diag.conn-trace.learned-route",
                    "First connection held at %1, then sent over the additional connection",
                ),
                "12:30",
            );
            assert!(
                actual.contains("VPN%1") && actual.contains("12:30"),
                "{language}: {actual}"
            );
            texts.route_labels[1].clear();
            let original = texts.get(key(
                "diag.conn-trace.learned-route",
                "First connection held at %1, then sent over the additional connection",
            ));
            assert_eq!(
                texts.fill_qt_first(
                    key(
                        "diag.conn-trace.learned-route",
                        "First connection held at %1, then sent over the additional connection"
                    ),
                    "12:30"
                ),
                original.replace("%1", "12:30")
            );
        }
    }

    #[test]
    fn vpn_provider_and_dns_guidance_uses_configured_connection_names() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home{name}".into(), "VPN{state}".into()];
            for id in [
                "settings.routing.providers.note",
                "settings.vpn-gateways.note",
                "vpn-onboarding.multi-hint",
                "vpn-onboarding.cleared-status",
                "tui.help.status-confirm-primary",
                "tui.status.primary-suggestion-ambiguous",
            ] {
                assert!(
                    texts.get(key(id, "")).contains("Home{name}"),
                    "{language}: {id}"
                );
            }
            for id in [
                "settings.routing.dns-compatibility.check-secondary",
                "settings.routing.dns-compatibility.verify-site",
                "settings.routing.dns-compatibility.browser-instructions",
                "settings.routing.dns-compatibility.reason.secondary-unavailable",
            ] {
                assert!(
                    texts.dynamic(id, "").contains("VPN{state}"),
                    "{language}: {id}"
                );
            }
            for (id, params, expected) in [
                (
                    "vpn-onboarding.confirmed-status",
                    vec![("name", "WireGuard")],
                    "Home{name}",
                ),
                (
                    "settings.routing.providers.removed",
                    vec![("name", "WireGuard")],
                    "Home{name}",
                ),
                (
                    "settings.routing.dns-compatibility.secondary-state",
                    vec![("state", "online")],
                    "VPN{state}",
                ),
                (
                    "notifications.vpn-client-offer.body",
                    vec![("name", "WireGuard"), ("apps", "App")],
                    "Home{name}",
                ),
                (
                    "notifications.vpn-gateway-trust.body",
                    vec![("address", "192.0.2.1")],
                    "Home{name}",
                ),
                (
                    "notifications.vpn-gateway-trust.body-program",
                    vec![("name", "WireGuard"), ("address", "192.0.2.1")],
                    "Home{name}",
                ),
            ] {
                let actual = texts.fill(key(id, ""), &params);
                assert!(
                    actual.contains(expected)
                        && params.iter().all(|(_, value)| actual.contains(value)),
                    "{language}: {id}: {actual}"
                );
            }
        }
    }

    #[test]
    fn suggestions_describe_the_configured_connection_names() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home".into(), "Work VPN".into()];
            for id in [
                "rules.suggestions.episode.reason.primary-responds",
                "rules.suggestions.inbox.sort-main-route",
                "rules.suggestions.inbox.behavior-responds",
                "rules.suggestions.inbox.behavior-responds-refusing",
                "rules.suggestions.inbox.behavior-stalls",
                "rules.suggestions.inbox.behavior-unknown",
                "tray.auto-rules.signal.main-link-blocked",
                "tui.suggestions.help.check",
                "tui.suggestions.help.toggles",
                "tui.suggestions.plain.check",
                "tui.suggestions.plain.toggles",
            ] {
                assert!(texts.get(key(id, "")).contains("Home"), "{language}: {id}");
            }
            for id in [
                "rules.suggestions.episode.reason.default-secondary",
                "rules.suggestions.episode.reason.secondary-unavailable",
                "rules.suggestions.episode.reason.secondary-failed",
                "tray.auto-rules.reach.confirmed",
                "tray.auto-rules.reach.unconfirmed",
                "tray.auto-rules.reach.unreachable",
                "tui.suggestions.help.add",
                "tui.suggestions.plain.add",
            ] {
                assert!(
                    texts.get(key(id, "")).contains("Work VPN"),
                    "{language}: {id}"
                );
            }
            let intro = texts.get(key("rules.suggestions.inbox.intro", ""));
            assert!(
                intro.contains("Home") && intro.contains("Work VPN"),
                "{language}: {intro}"
            );
        }
    }

    #[test]
    fn suggestion_counts_and_names_do_not_rewrite_user_connection_names() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home{name}".into(), "VPN{app}".into()];
            for (id, parameter, expected) in [
                (
                    "rules.suggestions.inbox.show-served-by-main-link",
                    "n",
                    "Home{name}",
                ),
                (
                    "rules.suggestions.inbox.empty-served-by-main-link",
                    "n",
                    "Home{name}",
                ),
                ("rules.suggestions.inbox.reach-app", "app", "VPN{app}"),
                ("tray.auto-rules.body-blocked", "name", "Home{name}"),
                ("tray.auto-rules.body-app-blocked", "name", "Home{name}"),
                ("status.main-route-check-started", "count", "Home{name}"),
            ] {
                let actual = texts.fill(key(id, ""), &[(parameter, "7")]);
                assert!(
                    actual.contains(expected) && actual.contains('7'),
                    "{language}: {id}: {actual}"
                );
            }
        }
    }

    #[test]
    fn parameterized_messages_keep_custom_labels_and_arguments() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home{name}".into(), "VPN{interface}".into()];
            for (id, expected, args) in [
                (
                    "diag.outage-blocks.episode-active",
                    "VPN{interface}",
                    vec![("since", "yesterday")],
                ),
                (
                    "rules.overlaps.duplicate",
                    "Home{name}",
                    vec![("winner", "rule"), ("winner-route", "link")],
                ),
                (
                    "rules.main-route.check-started",
                    "Home{name}",
                    vec![("count", "7")],
                ),
                (
                    "rules.main-route.check-progress",
                    "Home{name}",
                    vec![("done", "2"), ("total", "7")],
                ),
                (
                    "rules.main-route.check-done",
                    "Home{name}",
                    vec![("answered", "2"), ("silent", "3"), ("other", "4")],
                ),
                (
                    "vpn-onboarding.kernel-tunnel-assign",
                    "VPN{interface}",
                    vec![("name", "tunnel"), ("interface", "adapter")],
                ),
                (
                    "tray.auto-rules.body-app-own-resolver",
                    "VPN{interface}",
                    vec![("name", "browser")],
                ),
            ] {
                let actual = texts.fill(key(id, ""), &args);
                assert!(actual.contains(expected), "{language}: {id}: {actual}");
                for (_, value) in args {
                    assert!(actual.contains(value), "{language}: {id}: {actual}");
                }
            }
        }
    }

    #[test]
    fn rule_conflicts_and_suggestion_evidence_show_configured_connections() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            texts.route_labels = ["Home".into(), "Work VPN".into()];
            for id in [
                "rules.overlaps.main-stays",
                "rules.app-pins.tooltip",
                "tray.auto-rules.signal.http-path-reachability",
                "tray.auto-rules.signal.shared-address-reachability",
                "tray.auto-rules.signal.app-main-link-blocked",
                "tray.auto-rules.body-http-path",
            ] {
                let actual = texts.get(key(id, ""));
                assert!(
                    actual.contains("Home") && actual.contains("Work VPN"),
                    "{language}: {id}: {actual}"
                );
            }
            for id in [
                "dialog.merge.duplicates-hint",
                "rules.action.export-source-primary",
                "rules.column.main-route",
                "tray.auto-rules.title-blocked",
                "tray.auto-rules.title-app-blocked",
                "tray.auto-rules.title-mixed-blocked",
                "tray.auto-rules.body-mixed-blocked",
            ] {
                assert!(texts.get(key(id, "")).contains("Home"), "{language}: {id}");
            }
            for id in [
                "rules.action.export-source-secondary",
                "rules.suggestions.episode.reason.auto-probe-disabled",
                "tray.auto-rules.body-shared-address",
            ] {
                assert!(
                    texts.get(key(id, "")).contains("Work VPN"),
                    "{language}: {id}"
                );
            }
        }
    }

    #[test]
    fn custom_connection_names_appear_in_notice_and_wizard_phrases() {
        for language in ["en", "ru"] {
            let mut texts = Texts::load(Some(language), &[]);
            let title = key(
                "notifications.enforcement.primary-down.title",
                "The main connection is not up",
            );
            let default = texts.get(title);
            texts.route_labels = ["Home".into(), "VPN".into()];
            assert!(texts.get(title).contains("Home"));
            assert!(texts
                .get(key(
                    "settings.traffic.through-primary",
                    "Through the main adapter"
                ))
                .contains("Home"));
            assert!(texts
                .fill(
                    key(
                        "dialog.first-run-wizard.review-secondary",
                        "Additional connection: {name}"
                    ),
                    &[("name", "adapter")]
                )
                .contains("VPN"));
            assert!(texts
                .get(key(
                    "dialog.unroutable-secondary.body-assign",
                    "You are about to assign it as your additional connection."
                ))
                .contains("VPN"));
            assert!(texts
                .get(key(
                    "dialog.unroutable-secondary.body-assign-primary",
                    "You are about to make it your main connection."
                ))
                .contains("Home"));
            assert!(texts
                .get(key(
                    "dialog.first-run-wizard.secondary-adapter-assigned",
                    "Additional connection: {name}."
                ))
                .contains("VPN"));
            texts.route_labels = Default::default();
            assert_eq!(texts.get(title), default);
            texts.route_labels[1] = "{name}".into();
            let filled = texts.fill(
                key(
                    "dialog.first-run-wizard.secondary-adapter-assigned",
                    "Additional connection: {name}.",
                ),
                &[("name", "adapter")],
            );
            assert!(filled.contains("{name}"), "{filled}");
            assert!(filled.contains("adapter"), "{filled}");
        }
    }

    fn langs() -> Vec<String> {
        vec!["en".to_string(), "ru".to_string()]
    }

    /// The loaded texts are in the language the flag names, whatever the
    /// system says.
    #[test]
    fn the_flag_picks_the_texts_not_only_the_id() {
        let ru = Texts::load(Some("ru"), &["en-US".into()]);
        let en = Texts::load(Some("en"), &["ru-RU".into()]);
        assert_eq!((ru.language(), en.language()), ("ru", "en"));
        let key = crate::keys::APP_UNRESOLVED_TITLE;
        assert_ne!(ru.get(key), en.get(key));
        assert_eq!(en.get(key), key.en);
    }

    #[test]
    fn the_flag_outranks_the_system() {
        assert_eq!(
            choose_language(Some("ru"), &["en-US".into()], &langs()),
            "ru"
        );
    }

    #[test]
    fn a_system_tag_maps_to_its_base_language() {
        assert_eq!(
            choose_language(None, &["ru_RU.UTF-8".into()], &langs()),
            "ru"
        );
        assert_eq!(choose_language(None, &["ru-RU".into()], &langs()), "ru");
    }

    #[test]
    fn an_untranslated_candidate_is_skipped_not_widened() {
        assert_eq!(
            choose_language(Some("de"), &["fr_FR.UTF-8".into(), "ru".into()], &langs()),
            "ru"
        );
    }

    #[test]
    fn nothing_translated_means_english() {
        assert_eq!(
            choose_language(None, &["C".into(), "de".into()], &langs()),
            "en"
        );
        assert_eq!(choose_language(None, &[], &langs()), "en");
    }
}
