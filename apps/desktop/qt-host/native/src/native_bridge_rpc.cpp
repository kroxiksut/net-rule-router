#include "native_bridge.h"

QString NrrNativeBridge::rpcServiceHealthGet() {
    return emitRpcRequest(QStringLiteral("service.health.get"), QJsonObject());
}

QString NrrNativeBridge::rpcRoutePolicyUpdate(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("route.policy.update"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcRouteLinkProviderSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("route.link-provider.set"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcRouteVpnGatewaysSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("route.vpn-gateways.set"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcLocalNetworksGet() {
    return emitRpcRequest(QStringLiteral("settings.local-networks.get"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcLocalNetworksSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("settings.local-networks.set"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcAutoRuleCandidatesList() {
    return emitRpcRequest(QStringLiteral("autorules.candidates.list"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcManagedPolicyStatusGet() {
    return emitRpcRequest(QStringLiteral("managed-policy.status.get"), QJsonObject());
}

QString NrrNativeBridge::rpcManagedPolicyChange(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("managed-policy.change"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcManagedPolicyRequestsList() {
    return emitRpcRequest(QStringLiteral("managed-policy.requests.list"), QJsonObject());
}

QString NrrNativeBridge::rpcManagedPolicyRequestsSubmit(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("managed-policy.requests.submit"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcManagedPolicyRequestsReject(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("managed-policy.requests.reject"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcManagedPolicyRequestsApprove(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("managed-policy.requests.approve"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcAutoRuleCandidatesAccept(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("autorules.candidates.accept"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcAutoRuleCandidatesDismiss(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("autorules.candidates.dismiss"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcRefusingAnchorSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("autorules.refusing-anchor.set"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcAutoRuleCandidatesProbe(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("autorules.candidates.probe"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcAutoRuleDiscoveryFeedback(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("autorules.discovery.feedback"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcAutoRuleCandidatesForget(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("autorules.candidates.forget"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcAutoRuleDismissedList() {
    return emitRpcRequest(QStringLiteral("autorules.dismissed.list"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcAutoRuleDismissedRestore(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("autorules.dismissed.restore"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcVerifyVerdictsList() {
    return emitRpcRequest(QStringLiteral("rules.verify.verdicts.list"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcVerifyVerdictsAccept(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("rules.verify.verdicts.accept"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcVerifyVerdictsDismiss(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("rules.verify.verdicts.dismiss"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcBlockNoticeMutesList() {
    return emitRpcRequest(QStringLiteral("block-notices.mutes.list"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcDnsCompatibilityRecheck() {
    return emitRpcRequest(QStringLiteral("dns.compatibility.recheck"), QJsonObject());
}

QString NrrNativeBridge::rpcOpenChromeDnsSettings() {
    return emitRpcRequest(QStringLiteral("local.open-chrome-dns-settings"), QJsonObject());
}

QString NrrNativeBridge::rpcBlockNoticeMutesSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("block-notices.mutes.set"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcBlockNoticeMutesRemove(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("block-notices.mutes.remove"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcBlockNoticeMutesClear() {
    return emitRpcRequest(QStringLiteral("block-notices.mutes.clear"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcBlockNoticeJournalList() {
    return emitRpcRequest(QStringLiteral("block-notices.journal.list"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcBlockNoticeJournalAck(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("block-notices.journal.ack"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcBlockNoticeRouteToSecondary(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("block-notices.route-to-secondary"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcPrincipalDataPurge(bool includeRulesHistory,
                                              bool allPrincipals) {
    QJsonObject payload;
    payload.insert(QStringLiteral("include-rules-history"), includeRulesHistory);
    payload.insert(QStringLiteral("all-principals"), allPrincipals);
    return emitRpcRequest(QStringLiteral("principal-data.purge"), payload);
}

QString NrrNativeBridge::rpcPrincipalDataCount() {
    return emitRpcRequest(QStringLiteral("principal-data.count"), QJsonObject());
}

QString NrrNativeBridge::rpcDohResolversGet() {
    return emitRpcRequest(QStringLiteral("doh.resolvers.get"), QJsonObject());
}

QString NrrNativeBridge::rpcTrafficStatsGet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("traffic-stats.get"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcTrafficStatsSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("traffic-stats.set"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcTrafficStatsClear() {
    return emitRpcRequest(QStringLiteral("traffic-stats.clear"), QJsonObject());
}

QString NrrNativeBridge::rpcTrafficHistoryMergeSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("traffic-stats.history-merge.set"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcDohResolversSet(const QString &resolversJson) {
    QJsonParseError parseError{};
    const QJsonDocument doc =
        QJsonDocument::fromJson(resolversJson.toUtf8(), &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        // An empty object would be read as "clear the list".
        qWarning() << "doh.resolvers.set: unreadable payload, nothing sent";
        return {};
    }
    return emitRpcRequest(QStringLiteral("doh.resolvers.set"), doc.object());
}

QString NrrNativeBridge::rpcLocalDnsSuffixesGet() {
    return emitRpcRequest(QStringLiteral("dns.local-suffixes.get"), QJsonObject());
}

QString NrrNativeBridge::rpcLocalDnsSuffixesSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("dns.local-suffixes.set"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcBrokerRevoke() {
    return emitRpcRequest(QStringLiteral("local.broker-revoke"), QJsonObject());
}

QString NrrNativeBridge::rpcBrokerStatus(const QJsonObject &payload) {
    return emitRpcRequest(QStringLiteral("local.broker-status"), payload);
}

QString NrrNativeBridge::emitServiceControlRpc(const QString &action,
                                  const QString &serviceExePath) {
    QJsonObject obj;
    obj.insert(QStringLiteral("action"), action);
    obj.insert(QStringLiteral("service-exe-path"), serviceExePath);
    return emitRpcRequest(QStringLiteral("local.service-control"), obj);
}

QString NrrNativeBridge::rpcSnapshotInitialGet() {
    return emitRpcRequest(QStringLiteral("snapshot.initial.get"), QJsonObject());
}

QString NrrNativeBridge::rpcRulesList() {
    return emitRpcRequest(QStringLiteral("rules.list"), QJsonObject());
}

QString NrrNativeBridge::rpcRulesRecentChangesList(qint64 since) {
    QJsonObject obj;
    obj.insert(QStringLiteral("since"), QJsonValue(since));
    return emitRpcRequest(QStringLiteral("rules.recent-changes.list"), obj);
}

QString NrrNativeBridge::rpcRulesAppPathCoverage(const QString &value, const QString &route) {
    QJsonObject obj;
    obj.insert(QStringLiteral("value"), value);
    obj.insert(QStringLiteral("route"), route);
    return emitRpcRequest(QStringLiteral("rules.app-path-coverage.get"), obj);
}

QString NrrNativeBridge::rpcRulesOverridePreview(const QString &value, const QString &route) {
    QJsonObject obj;
    obj.insert(QStringLiteral("value"), value);
    obj.insert(QStringLiteral("route"), route);
    return emitRpcRequest(QStringLiteral("rules.override.preview"), obj);
}

QString NrrNativeBridge::rpcRulesOverrideGrant(const QString &token, const QString &typedValue,
                                               const QString &term) {
    QJsonObject obj;
    obj.insert(QStringLiteral("token"), token);
    obj.insert(QStringLiteral("typed-value"), typedValue);
    obj.insert(QStringLiteral("term"), term);
    return emitRpcRequest(QStringLiteral("rules.override.grant"), obj);
}

QString NrrNativeBridge::rpcRulesOverrideRevoke(const QString &value, const QString &route) {
    QJsonObject obj;
    obj.insert(QStringLiteral("value"), value);
    obj.insert(QStringLiteral("route"), route);
    return emitRpcRequest(QStringLiteral("rules.override.revoke"), obj);
}

QString NrrNativeBridge::rpcRetentionSettingsGet() {
    return emitRpcRequest(QStringLiteral("settings.retention.get"), QJsonObject());
}

QString NrrNativeBridge::rpcBrowserPolicyGet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("browser.policy.get"), QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcIpInsightConsentGet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("ip-insight.consent.get"), QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcIpInsightConsentPrepare(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("ip-insight.consent.prepare"), QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcIpInsightConsentSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("ip-insight.consent.set"), QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcBrowserPolicySecondarySet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("browser.policy.secondary.set"), QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcRetentionSettingsSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("settings.retention.set"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcLogRetentionConfigGet() {
    return emitRpcRequest(QStringLiteral("settings.log-retention.get"), QJsonObject());
}

QString NrrNativeBridge::rpcLogRetentionConfigSet(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("settings.log-retention.set"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcApplyFailurePolicySet(const QString &policy) {
    QJsonObject obj;
    obj.insert(QStringLiteral("policy"), policy);
    return emitRpcRequest(QStringLiteral("settings.apply-failure-policy.set"), obj);
}

QString NrrNativeBridge::rpcStorageUsageGet() {
    return emitRpcRequest(QStringLiteral("storage.usage.get"), QJsonObject());
}

QString NrrNativeBridge::rpcThirdPartyComponentsList() {
    return emitRpcRequest(QStringLiteral("third-party.components.list"), QJsonObject());
}

QString NrrNativeBridge::rpcRoutingPauseGet() {
    return emitRpcRequest(QStringLiteral("routing.pause.get"), QJsonObject());
}

QString NrrNativeBridge::rpcRoutingPauseToggle(bool paused, const QString &reason) {
    QJsonObject obj;
    obj.insert(QStringLiteral("paused"), paused);
    if (!reason.isEmpty()) {
        obj.insert(QStringLiteral("reason"), reason);
    }
    return emitRpcRequest(QStringLiteral("routing.pause.toggle"), obj);
}

QString NrrNativeBridge::rpcRoutingPauseFor(const QString &term, const QString &reason) {
    QJsonObject obj;
    obj.insert(QStringLiteral("paused"), true);
    obj.insert(QStringLiteral("term"), term);
    if (!reason.isEmpty()) {
        obj.insert(QStringLiteral("reason"), reason);
    }
    return emitRpcRequest(QStringLiteral("routing.pause.toggle"), obj);
}

QString NrrNativeBridge::rpcAutostartToggle(bool enabled) {
    QJsonObject obj;
    obj.insert(QStringLiteral("enabled"), enabled);
    return emitRpcRequest(QStringLiteral("autostart.toggle"), obj);
}

QString NrrNativeBridge::rpcConsolePathState() {
    return emitRpcRequest(QStringLiteral("local.console-path.state"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcConsolePathRegister() {
    return emitRpcRequest(QStringLiteral("local.console-path.register"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcConsolePathUnregister() {
    return emitRpcRequest(QStringLiteral("local.console-path.unregister"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcMutationSubmit(const QString &mutationKind,
                                          const QVariantMap &payload,
                                          bool dryRun,
                                          const QString &confirmationToken) {
    QJsonObject obj;
    obj.insert(QStringLiteral("mutation-kind"), mutationKind);
    obj.insert(QStringLiteral("payload"),
               QJsonObject::fromVariantMap(payload));
    obj.insert(QStringLiteral("dry-run"), dryRun);
    if (!confirmationToken.isEmpty()) {
        // Token must travel at envelope root, not payload root. The
        // launcher's build_request_envelope
        // promotes payload["_envelope_confirmation_token"] into
        // envelope["confirmation-token"]; putting it as a plain
        // "confirmation-token" payload field silently dropped it,
        // and the server returned PreconditionFailed because no
        // token reached the dispatcher.
        obj.insert(QStringLiteral("_envelope_confirmation_token"),
                   confirmationToken);
    }
    return emitRpcRequest(QStringLiteral("mutation.submit"), obj);
}

QString NrrNativeBridge::rpcRollbackRequest(const QString &targetRevisionId,
                                           bool dryRun,
                                           const QString &confirmationToken) {
    QJsonObject obj;
    if (!targetRevisionId.isEmpty()) {
        obj.insert(QStringLiteral("target-revision-id"), targetRevisionId);
    }
    obj.insert(QStringLiteral("dry-run"), dryRun);
    if (!confirmationToken.isEmpty()) {
        obj.insert(QStringLiteral("_envelope_confirmation_token"), confirmationToken);
    }
    return emitRpcRequest(QStringLiteral("revision.rollback.request"), obj);
}

QString NrrNativeBridge::rpcProductImpactDisable(const QString &reason,
                                                bool dryRun,
                                                const QString &confirmationToken,
                                                const QString &term) {
    QJsonObject obj;
    obj.insert(QStringLiteral("reason"), reason);
    obj.insert(QStringLiteral("dry-run"), dryRun);
    if (!term.isEmpty()) {
        obj.insert(QStringLiteral("term"), term);
    }
    if (!confirmationToken.isEmpty()) {
        obj.insert(QStringLiteral("_envelope_confirmation_token"),
                   confirmationToken);
    }
    return emitRpcRequest(
        QStringLiteral("product-impact.disable.temporary"), obj);
}

QString NrrNativeBridge::rpcSettingsExportFull(
        const QString &rulesFilePathPrimary,
        const QString &rulesFilePathSecondary,
        const QJsonObject &passthroughPrimary,
        const QJsonObject &passthroughSecondary) {
    QJsonObject obj;
    if (!rulesFilePathPrimary.isEmpty()) {
        obj.insert(QStringLiteral("rules-file-path-primary"),
                   rulesFilePathPrimary);
    }
    if (!rulesFilePathSecondary.isEmpty()) {
        obj.insert(QStringLiteral("rules-file-path-secondary"),
                   rulesFilePathSecondary);
    }
    if (!passthroughPrimary.isEmpty()) {
        obj.insert(QStringLiteral("passthrough-sections-primary"),
                   passthroughPrimary);
    }
    if (!passthroughSecondary.isEmpty()) {
        obj.insert(QStringLiteral("passthrough-sections-secondary"),
                   passthroughSecondary);
    }
    return emitRpcRequest(QStringLiteral("settings.export.full"), obj);
}
