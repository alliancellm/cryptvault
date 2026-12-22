#ifndef CRYPTVAULT_UI_COMMON_HPP
#define CRYPTVAULT_UI_COMMON_HPP

#include "secure_allocator.hpp"

#include <QString>
#include <QWidget>

class QApplication;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;

namespace ui {

// Applies the Fusion style plus a light or dark palette/stylesheet that
// follows the desktop colour scheme. Safe to call again on scheme changes.
void apply_theme(QApplication& app);

// Converts user input to a SecureString and wipes the temporary UTF-8 copy.
SecureString to_secure(const QString& text);
QString to_qstring(const SecureString& s);

// Sets a dynamic style property and re-polishes so the stylesheet updates.
void set_style_property(QWidget* w, const char* name, const QString& value);

// Small "Show"/"Hide" toggle bound to a password QLineEdit.
QPushButton* make_reveal_button(QLineEdit* edit, QWidget* parent);

// Strength bar + caption, driven by CryptoEngine::estimate_entropy_bits().
class StrengthMeter : public QWidget {
public:
    explicit StrengthMeter(QWidget* parent = nullptr);
    void update_for(const QString& password);

private:
    QProgressBar* bar_;
    QLabel* caption_;
};

}  // namespace ui

#endif
