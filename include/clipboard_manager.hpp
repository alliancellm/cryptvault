#ifndef CRYPTVAULT_CLIPBOARD_MANAGER_HPP
#define CRYPTVAULT_CLIPBOARD_MANAGER_HPP

#include "secure_allocator.hpp"

#include <QDeadlineTimer>
#include <QObject>
#include <QPointer>
#include <QTimer>

#include <chrono>

class SecretMimeData;

// Copies secrets to the system clipboard and removes them after a timeout.
//
// The secret is served lazily from a custom QMimeData that stops returning
// data once it expires, so the content disappears even on Wayland
// compositors that ignore clipboard changes from unfocused windows. The
// "x-kde-passwordManagerHint: secret" type asks KDE Klipper (and compatible
// clipboard managers) not to keep the value in their history.
//
// Uses Qt's clipboard API only: no external processes, no shell.
class ClipboardManager : public QObject {
    Q_OBJECT

public:
    explicit ClipboardManager(QObject* parent = nullptr);
    ~ClipboardManager() override;

    void copy_secret(const SecureString& data, std::chrono::seconds timeout = std::chrono::seconds(30));

    // Removes our secret immediately (no-op if the clipboard was replaced by
    // something else in the meantime).
    void clear_now();

    [[nodiscard]] bool active() const;

Q_SIGNALS:
    // Emitted once per second while a secret is on the clipboard and with
    // seconds_left == 0 when it has been cleared.
    void countdown(int seconds_left);

private:
    void on_tick();

    QPointer<SecretMimeData> mime_;
    QDeadlineTimer deadline_;
    QTimer tick_;
};

#endif
