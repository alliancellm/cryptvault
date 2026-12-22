#include "clipboard_manager.hpp"

#include <QClipboard>
#include <QGuiApplication>
#include <QMimeData>
#include <QStringList>

#include <cmath>

// QMimeData that produces the secret on demand and can be revoked.
class SecretMimeData : public QMimeData {
public:
    explicit SecretMimeData(const SecureString& secret) : secret_(secret) {}
    ~SecretMimeData() override { secret_.clear(); }

    void expire() {
        expired_ = true;
        secret_.clear();
    }

    QStringList formats() const override {
        if (expired_) return {};
        return {QStringLiteral("text/plain;charset=utf-8"), QStringLiteral("text/plain"),
                QStringLiteral("x-kde-passwordManagerHint")};
    }

    bool hasFormat(const QString& mime_type) const override {
        return formats().contains(mime_type);
    }

protected:
    QVariant retrieveData(const QString& mime_type, QMetaType type) const override {
        if (expired_) return {};
        if (mime_type == QLatin1String("x-kde-passwordManagerHint")) {
            return QByteArray("secret");
        }
        if (mime_type.startsWith(QLatin1String("text/plain"))) {
            const QByteArray bytes(secret_.data(), static_cast<qsizetype>(secret_.size()));
            if (type.id() == QMetaType::QString) return QString::fromUtf8(bytes);
            return bytes;
        }
        return {};
    }

private:
    SecureString secret_;
    bool expired_ = false;
};

ClipboardManager::ClipboardManager(QObject* parent) : QObject(parent) {
    tick_.setInterval(1000);
    connect(&tick_, &QTimer::timeout, this, &ClipboardManager::on_tick);
}

ClipboardManager::~ClipboardManager() {
    clear_now();
}

void ClipboardManager::copy_secret(const SecureString& data, std::chrono::seconds timeout) {
    clear_now();

    auto* mime = new SecretMimeData(data);
    QGuiApplication::clipboard()->setMimeData(mime, QClipboard::Clipboard);  // takes ownership
    mime_ = mime;

    deadline_ = QDeadlineTimer(timeout);
    tick_.start();
    Q_EMIT countdown(static_cast<int>(timeout.count()));
}

bool ClipboardManager::active() const {
    return !mime_.isNull() && tick_.isActive();
}

void ClipboardManager::clear_now() {
    const bool was_active = tick_.isActive();
    tick_.stop();

    if (!mime_.isNull()) {
        mime_->expire();
        QClipboard* cb = QGuiApplication::clipboard();
        // Only clear if the clipboard still holds our data; never wipe
        // something the user copied afterwards.
        if (cb && cb->mimeData(QClipboard::Clipboard) == mime_.data()) {
            cb->clear(QClipboard::Clipboard);
        }
        mime_.clear();
    }
    if (was_active) Q_EMIT countdown(0);
}

void ClipboardManager::on_tick() {
    // Another application took over the clipboard; Qt deleted our data.
    if (mime_.isNull()) {
        tick_.stop();
        Q_EMIT countdown(0);
        return;
    }
    const qint64 ms = deadline_.remainingTime();
    if (ms <= 0) {
        clear_now();
        return;
    }
    Q_EMIT countdown(static_cast<int>(std::ceil(static_cast<double>(ms) / 1000.0)));
}
