#include <QJsonDocument>
#include <QJsonObject>
#include <QQmlContext>
#include <QQmlEngine>
#include <QtQuickTest/quicktest.h>

// This is the same JSON -> QVariantMap -> QQmlContext conversion as the
// production Qt host, not a JavaScript object literal created by the fixture.
class NativeContextSetup : public QObject {
    Q_OBJECT
public slots:
    void qmlEngineAvailable(QQmlEngine *engine) {
        const auto doc = QJsonDocument::fromJson(
            R"({"requires":[],"requiresKill":["killSwitch"],"surfaces":["gui","tui"]})");
        engine->rootContext()->setContextProperty("nrrNativeContext", doc.object().toVariantMap());
    }
};

QUICK_TEST_MAIN_WITH_SETUP(nrr_search_native_context, NativeContextSetup)
#include "main.moc"
