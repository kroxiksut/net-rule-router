#include "native_bridge.h"
#include <QSaveFile>

// Temp file plus rename, reported written only once `commit()` has flushed it:
// a full disk or an AV lock fails here instead of leaving an empty rules file
// whose hash the GUI already recorded as synced.
static bool saveFileContents(const char *op, const QString &path,
                             const QByteArray &bytes) {
    QSaveFile file(path);
    // A link at `path` is written through to its target (a rules file the user
    // linked on purpose). A folder the user may write in but not create files
    // in stays writable in place, still checked at commit; that path can leave
    // a truncated file on failure, so it is logged.
    file.setDirectWriteFallback(true);
    if (!QFileInfo(QFileInfo(path).absolutePath()).isWritable()) {
        qWarning() << op << "folder not writable, saving in place:" << path;
    }
    if (!file.open(QIODevice::WriteOnly)) {
        qWarning() << op << "open failed:" << path << "error=" << file.errorString();
        return false;
    }
    const qint64 written = file.write(bytes);
    if (written != bytes.size()) {
        qWarning() << op << "short write to" << path << "wrote=" << written
                   << "of" << bytes.size() << "error=" << file.errorString();
        file.cancelWriting();
        return false;
    }
    if (!file.commit()) {
        qWarning() << op << "commit failed:" << path << "error=" << file.errorString();
        return false;
    }
    return true;
}

QString NrrNativeBridge::readFileBytes(const QString &path) {
    constexpr qint64 MAX_BYTES = 1024 * 1024;
    QFile file(path);
    if (!file.exists()) {
        qWarning() << "readFileBytes: file does not exist:" << path;
        return QString();
    }
    if (file.size() > MAX_BYTES) {
        qWarning() << "readFileBytes: file exceeds 1 MiB cap:" << path
                   << "size=" << file.size();
        return QString();
    }
    if (!file.open(QIODevice::ReadOnly)) {
        qWarning() << "readFileBytes: open failed:" << path
                   << "reason=" << file.errorString();
        return QString();
    }
    const QByteArray bytes = file.readAll();
    return QString::fromLatin1(bytes.toBase64());
}

QVariantMap NrrNativeBridge::statFile(const QString &path) {
    QVariantMap out;
    if (path.isEmpty()) {
        out.insert(QStringLiteral("exists"), false);
        out.insert(QStringLiteral("size"), 0);
        out.insert(QStringLiteral("mtime"), 0);
        return out;
    }
    const QFileInfo info(path);
    if (!info.exists() || !info.isFile()) {
        out.insert(QStringLiteral("exists"), false);
        out.insert(QStringLiteral("size"), 0);
        out.insert(QStringLiteral("mtime"), 0);
        return out;
    }
    out.insert(QStringLiteral("exists"), true);
    out.insert(QStringLiteral("size"), info.size());
    out.insert(QStringLiteral("mtime"),
               static_cast<qint64>(info.lastModified().toSecsSinceEpoch()));
    return out;
}

QString NrrNativeBridge::rpcCanonicalRulesHash(const QString &rulesJson) {
    QJsonObject obj;
    obj.insert(QStringLiteral("rules-json"), rulesJson);
    return emitRpcRequest(QStringLiteral("local.canonical-rules-hash"),
                          obj);
}

QString NrrNativeBridge::rpcRulesOverlaps(const QString &rulesJson, bool includeSubdomains) {
    QJsonObject obj;
    obj.insert(QStringLiteral("rules-json"), rulesJson);
    obj.insert(QStringLiteral("include-subdomains"), includeSubdomains);
    return emitRpcRequest(QStringLiteral("local.rules-overlaps"), obj);
}

QString NrrNativeBridge::rpcRuleValueVerdict(const QString &ruleType, const QString &matchValue,
                                             const QString &route) {
    QJsonObject obj;
    obj.insert(QStringLiteral("rule-type"), ruleType);
    obj.insert(QStringLiteral("match-value"), matchValue);
    if (!route.isEmpty())
        obj.insert(QStringLiteral("route"), route);
    return emitRpcRequest(QStringLiteral("local.rule-value-verdict"), obj);
}

QString NrrNativeBridge::rpcRuleValuesVerdicts(const QString &valuesJson) {
    QJsonObject obj;
    obj.insert(QStringLiteral("values-json"), valuesJson);
    return emitRpcRequest(QStringLiteral("local.rule-values-verdicts"), obj);
}

QString NrrNativeBridge::rpcVpnDiscover() {
    return emitRpcRequest(QStringLiteral("local.vpn.discover"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcBrowserInventory() {
    return emitRpcRequest(QStringLiteral("local.browser.inventory"), QJsonObject());
}

QString NrrNativeBridge::rpcAppGroupsDiscover() {
    return emitRpcRequest(QStringLiteral("local.app-groups.discover"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcVmInventoryList(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("local.vm-inventory.list"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcVmNatBind(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("local.vm-nat.bind"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcSeedFromBrowserHistory() {
    return emitRpcRequest(QStringLiteral("diagnostics.seed-from-browser-history"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcSystemTheme() {
    return emitRpcRequest(QStringLiteral("local.system-theme"), QJsonObject());
}

QString NrrNativeBridge::rpcHostsFileHasEntries() {
    return emitRpcRequest(QStringLiteral("local.hosts-file.has-entries"), QJsonObject());
}

QString NrrNativeBridge::rpcServiceInfo() {
    return emitRpcRequest(QStringLiteral("local.service-info"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcUserSettingsIntentGet() {
    return emitRpcRequest(QStringLiteral("local.user-settings.intent-get"),
                          QJsonObject());
}

QString NrrNativeBridge::rpcUserSettingsIntentRecord(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("local.user-settings.intent-record"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcUserSettingsRulesFileWritten(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("local.user-settings.rules-file-written"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcUserSettingsRulesFilesHandEdited(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("local.user-settings.rules-files-hand-edited"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcUserSettingsRulesFileWrite(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("local.user-settings.rules-file-write"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcUserSettingsFollow(const QVariantMap &payload) {
    return emitRpcRequest(QStringLiteral("local.user-settings.follow"),
                          QJsonObject::fromVariantMap(payload));
}

QString NrrNativeBridge::rpcOverlapRevokeConfirmation(const QString &key) {
    QJsonObject payload;
    payload.insert(QStringLiteral("key"), key);
    return emitRpcRequest(QStringLiteral("local.overlaps.revoke-confirmation"), payload);
}

QString NrrNativeBridge::rpcUpdateCheckRun() {
    return emitRpcRequest(QStringLiteral("local.update-check.run"),
                          QJsonObject());
}

QString NrrNativeBridge::detectOsLocale() {
    return QLocale::system().name().toLower();
}

QString NrrNativeBridge::listCountryPresets(const QString &countryCode) {
    const QString cc = countryCode.trimmed().toLower();
    if (cc.isEmpty()) {
        return QStringLiteral("[]");
    }
    const QString presetsRoot = findPresetsRoot();
    if (presetsRoot.isEmpty()) {
        qWarning() << "listCountryPresets: could not locate presets/ root";
        return QStringLiteral("[]");
    }
    const QDir countryDir(QDir(presetsRoot).filePath(cc));
    if (!countryDir.exists()) {
        return QStringLiteral("[]");
    }
    QJsonArray packs;
    const QStringList entries = countryDir.entryList(
        QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QString &name : entries) {
        // Only emit packs that actually contain at least one of
        // the two preset files. Skips empty / README-only dirs.
        QDir packDir(countryDir.filePath(name));
        if (packDir.exists("rules_primary.txt")
                || packDir.exists("rules_secondary.txt")) {
            packs.append(name);
        }
    }
    return QJsonDocument(packs).toJson(QJsonDocument::Compact);
}

QString NrrNativeBridge::listAllPresets(const QString &rootOverride) {
    const QString userRoot = rootOverride.trimmed();
    if (!userRoot.isEmpty()) {
        const QDir userDir(userRoot);
        if (!userDir.exists()) {
            qWarning() << "listAllPresets: user rule-set folder missing:" << userRoot;
            return QStringLiteral("[]");
        }
        return listUserPresets(userDir);
    }
    const QString presetsRoot = findPresetsRoot();
    if (presetsRoot.isEmpty()) {
        qWarning() << "listAllPresets: could not locate presets/ root";
        return QStringLiteral("[]");
    }
    QJsonArray out;
    const QDir root(presetsRoot);
    const QStringList countries =
        root.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QString &cc : countries) {
        const QDir countryDir(root.filePath(cc));
        const QStringList packs =
            countryDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
        for (const QString &pack : packs) {
            QDir packDir(countryDir.filePath(pack));
            if (packDir.exists("rules_primary.txt")
                    || packDir.exists("rules_secondary.txt")) {
                QJsonObject o;
                o.insert(QStringLiteral("country"), cc);
                o.insert(QStringLiteral("pack"), pack);
                o.insert(QStringLiteral("label"), cc + QStringLiteral("_") + pack);
                out.append(o);
            }
        }
    }
    return QJsonDocument(out).toJson(QJsonDocument::Compact);
}

QString NrrNativeBridge::resolvePresetPath(const QString &relativePath,
                                          const QString &rootOverride) {
    if (relativePath.isEmpty()) {
        return QString();
    }
    // The caller names a set inside a preset root; a relative path that
    // climbs out of it names something else entirely, and this result is
    // handed straight to a file read.
    if (relativePath.contains(QStringLiteral(".."))
        || QDir::isAbsolutePath(relativePath)) {
        qWarning() << "resolvePresetPath: refusing to leave the preset root:"
                   << relativePath;
        return QString();
    }
    const QString userRoot = rootOverride.trimmed();
    if (!userRoot.isEmpty()) {
        const QDir userDir(userRoot);
        if (userDir.exists()) {
            const QString p = userDir.filePath(relativePath);
            if (QFile::exists(p)) {
                return p;
            }
        }
        // A set with only one of the two files is normal, so this is not
        // worth a warning — the caller reports "nothing readable" once.
        return QString();
    }
    // Try presets/<relativePath> first (country packs).
    const QString presetsRoot = findPresetsRoot();
    if (!presetsRoot.isEmpty()) {
        const QString p = QDir(presetsRoot).filePath(relativePath);
        if (QFile::exists(p)) {
            return p;
        }
    }
    // Fall back to configs/presets/<relativePath> (builtin-demo).
    const QString configsRoot = findConfigsPresetsRoot();
    if (!configsRoot.isEmpty()) {
        const QString p = QDir(configsRoot).filePath(relativePath);
        if (QFile::exists(p)) {
            return p;
        }
    }
    qWarning() << "resolvePresetPath: not found:" << relativePath;
    return QString();
}

QString NrrNativeBridge::defaultLocalAppDataPath(const QString &filename) {
    if (filename.isEmpty()) {
        return QString();
    }
    const QString base = QStandardPaths::writableLocation(
        QStandardPaths::AppLocalDataLocation);
    if (base.isEmpty()) {
        qWarning() << "defaultLocalAppDataPath: AppLocalDataLocation empty";
        return QString();
    }
    QDir dir(base);
    if (!dir.exists() && !dir.mkpath(".")) {
        qWarning() << "defaultLocalAppDataPath: mkpath failed for" << base;
        return QString();
    }
    return dir.filePath(filename);
}

QString NrrNativeBridge::findPresetsRoot() const {
    return findBundledFile(applicationDir_, QStringLiteral("presets"));
}

QString NrrNativeBridge::listUserPresets(const QDir &root) const {
    QJsonArray out;
    const QStringList sets =
        root.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QString &name : sets) {
        QDir setDir(root.filePath(name));
        if (setDir.exists("rules_primary.txt")
                || setDir.exists("rules_secondary.txt")) {
            QJsonObject o;
            o.insert(QStringLiteral("country"), QString());
            o.insert(QStringLiteral("pack"), name);
            o.insert(QStringLiteral("label"), name);
            out.append(o);
            continue;
        }
        // One level deeper, so pointing the folder at the sets shipped
        // with the app (or at any copy of that tree) lists them instead of
        // reading as empty: those live at `<country>/<pack>/rules_*.txt`.
        const QStringList packs =
            setDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
        for (const QString &pack : packs) {
            QDir packDir(setDir.filePath(pack));
            if (!packDir.exists("rules_primary.txt")
                    && !packDir.exists("rules_secondary.txt")) {
                continue;
            }
            QJsonObject o;
            o.insert(QStringLiteral("country"), name);
            o.insert(QStringLiteral("pack"), pack);
            o.insert(QStringLiteral("label"),
                     name + QStringLiteral("_") + pack);
            out.append(o);
        }
    }
    if (out.isEmpty()
            && (root.exists("rules_primary.txt")
                || root.exists("rules_secondary.txt"))) {
        const QString ownName = root.dirName();
        QJsonObject o;
        o.insert(QStringLiteral("country"), QString());
        o.insert(QStringLiteral("pack"), QString());
        o.insert(QStringLiteral("label"),
                 ownName.isEmpty() ? QStringLiteral("rules") : ownName);
        out.append(o);
    }
    return QJsonDocument(out).toJson(QJsonDocument::Compact);
}

QString NrrNativeBridge::findConfigsPresetsRoot() const {
    return findBundledFile(applicationDir_, QStringLiteral("configs/presets"));
}

QString NrrNativeBridge::runtimeDiagnosticsPath(const QString &filename) {
    const QString name = filename.trimmed();
    if (name.isEmpty() || name.contains(QLatin1Char('/'))
            || name.contains(QLatin1Char('\\'))) {
        return QString();
    }
    QDir dir(appRuntimeDirectoryPath());
    if (!dir.exists(QStringLiteral("diagnostics"))
            && !dir.mkpath(QStringLiteral("diagnostics"))) {
        qWarning() << "runtimeDiagnosticsPath: mkpath failed under"
                   << dir.absolutePath();
        return QString();
    }
    return dir.filePath(QStringLiteral("diagnostics/") + name);
}

bool NrrNativeBridge::writeTextFile(const QString &path, const QString &text) {
    constexpr qint64 MAX_BYTES = 1024 * 1024;
    const QByteArray utf8 = text.toUtf8();
    if (utf8.size() > MAX_BYTES) {
        qWarning() << "writeTextFile: payload exceeds 1 MiB cap:" << path
                   << "size=" << utf8.size();
        return false;
    }
    return saveFileContents("writeTextFile:", path, utf8);
}

QString NrrNativeBridge::bundledPresetsRoot() {
    return findPresetsRoot();
}

bool NrrNativeBridge::isPathUnderBundledPresets(const QString &path) {
    const QString trimmed = path.trimmed();
    if (trimmed.isEmpty()) {
        return false;
    }
    const QFileInfo info(trimmed);
    const QString canonical = info.exists()
        ? info.canonicalFilePath()
        : QDir::cleanPath(info.absoluteFilePath());
    if (canonical.isEmpty()) {
        return false;
    }
    const QStringList roots = { findPresetsRoot(), findConfigsPresetsRoot() };
    for (const QString &root : roots) {
        if (root.isEmpty()) {
            continue;
        }
        const QFileInfo rootInfo(root);
        const QString canonicalRoot = rootInfo.exists()
            ? rootInfo.canonicalFilePath()
            : QDir::cleanPath(rootInfo.absoluteFilePath());
        if (canonicalRoot.isEmpty()) {
            continue;
        }
        if (canonical.compare(canonicalRoot, Qt::CaseInsensitive) == 0) {
            return true;
        }
        if (canonical.startsWith(canonicalRoot + QLatin1Char('/'), Qt::CaseInsensitive)) {
            return true;
        }
    }
    return false;
}

QString NrrNativeBridge::createPresetSetDir(const QString &rootDir,
                                           const QString &setName) {
    const QString root = rootDir.trimmed();
    const QString name = setName.trimmed();
    if (root.isEmpty() || name.isEmpty()) {
        return QString();
    }
    if (name.contains(QLatin1Char('/')) || name.contains(QLatin1Char('\\'))
            || name.contains(QLatin1Char(':')) || name == QStringLiteral(".")
            || name.contains(QStringLiteral(".."))) {
        qWarning() << "createPresetSetDir: refusing a name that is a path:"
                   << name;
        return QString();
    }
    QDir rootQDir(root);
    if (!rootQDir.exists()) {
        qWarning() << "createPresetSetDir: root does not exist:" << root;
        return QString();
    }
    const QString target = rootQDir.filePath(name);
    QDir targetDir(target);
    if (!targetDir.exists() && !rootQDir.mkpath(name)) {
        qWarning() << "createPresetSetDir: mkpath failed for" << target;
        return QString();
    }
    return target;
}

QString NrrNativeBridge::defaultRuleSetsDir(bool create) {
    const QString documents = QStandardPaths::writableLocation(
        QStandardPaths::DocumentsLocation);
    if (documents.isEmpty()) {
        return QString();
    }
    const QString dir = QDir(documents).filePath(QCoreApplication::applicationName());
    if (create && !QDir().mkpath(dir)) {
        qWarning() << "defaultRuleSetsDir: mkpath failed for" << dir;
        return QString();
    }
    return QDir::toNativeSeparators(dir);
}

bool NrrNativeBridge::writeFileBytes(const QString &path,
                                    const QString &base64) {
    // Whatever one service answer can carry: a settings export with the
    // rules of both routes is larger than a single rules file.
    constexpr qint64 MAX_BYTES = 4 * 1024 * 1024;
    const QByteArray bytes = QByteArray::fromBase64(
        base64.toUtf8(), QByteArray::AbortOnBase64DecodingErrors);
    if (bytes.isEmpty() && !base64.isEmpty()) {
        qWarning() << "writeFileBytes: base64 decode failed for"
                   << path;
        return false;
    }
    if (bytes.size() > MAX_BYTES) {
        qWarning() << "writeFileBytes: payload exceeds 4 MiB cap:"
                   << path << "size=" << bytes.size();
        return false;
    }
    return saveFileContents("writeFileBytes:", path, bytes);
}
