#include "ui_common.hpp"

#include "crypto_engine.hpp"

#include <QApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPalette>
#include <QProgressBar>
#include <QPushButton>
#include <QStyle>
#include <QStyleFactory>
#include <QStyleHints>
#include <QVBoxLayout>

#include <sodium.h>

#include <algorithm>
#include <cmath>

namespace ui {

namespace {

// Design tokens. Text/background pairs meet WCAG AA (>= 4.5:1).
struct Tokens {
    const char* window;
    const char* surface;
    const char* input;
    const char* border;
    const char* border_strong;
    const char* text;
    const char* muted;
    const char* accent;        // buttons (white text on it >= 4.5:1)
    const char* accent_hover;
    const char* accent_text;   // accent used as text / focus ring
    const char* danger;        // danger text
    const char* danger_bg;     // danger button background (white text)
    const char* warning;
    const char* success;
    const char* selection;
    const char* hover;
};

constexpr Tokens kDark{
    "#15171c", "#1d2026", "#23272f", "#323843", "#4a5260",
    "#e7e9ed", "#a4abb8",
    "#2563eb", "#1d4ed8", "#7aa7ff",
    "#f28b82", "#b42318", "#f5c451", "#5fd38d",
    "#27395e", "#262b34",
};

constexpr Tokens kLight{
    "#f4f5f7", "#ffffff", "#ffffff", "#d3d8e0", "#a9b1bd",
    "#1a1d24", "#5a6271",
    "#2563eb", "#1d4ed8", "#1d4ed8",
    "#b42318", "#b42318", "#a15c07", "#157f3c",
    "#dbe6fd", "#eef1f5",
};

bool prefers_dark(const QApplication& app) {
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    const Qt::ColorScheme scheme = app.styleHints()->colorScheme();
    if (scheme == Qt::ColorScheme::Dark) return true;
    if (scheme == Qt::ColorScheme::Light) return false;
#endif
    const QPalette pal = QApplication::palette();
    return pal.color(QPalette::Window).lightness() < 128;
}

QString build_stylesheet(const Tokens& t) {
    QString qss = QStringLiteral(R"(
* { outline: none; }
QWidget { color: @text; font-size: 14px; }
QMainWindow, QDialog, QWidget#page { background: @window; }
QToolTip { background: @surface; color: @text; border: 1px solid @border; padding: 4px 8px; }

QFrame[role="card"] { background: @surface; border: 1px solid @border; border-radius: 12px; }
QFrame[role="toolbar"] { background: @surface; border: none; border-bottom: 1px solid @border; }
QFrame[role="separator"] { background: @border; max-height: 1px; min-height: 1px; border: none; }

QLabel { background: transparent; }
QLabel[role="brand"] { font-size: 16px; font-weight: 600; }
QLabel[role="title"] { font-size: 22px; font-weight: 600; }
QLabel[role="heading"] { font-size: 18px; font-weight: 600; }
QLabel[role="field"] { color: @muted; font-size: 12px; font-weight: 600; }
QLabel[role="muted"] { color: @muted; font-size: 13px; }
QLabel[role="error"] { color: @danger; font-size: 13px; }
QLabel[role="success"] { color: @success; font-size: 13px; }
QLabel[role="warning"] { color: @warning; font-size: 13px; }
QLabel[role="chip"] { color: @accent_text; border: 1px solid @border_strong; border-radius: 10px; padding: 2px 10px; font-size: 12px; }
QLabel[role="value"] { font-size: 14px; }
QLabel[role="secret"] { font-family: monospace; font-size: 14px; }

QLineEdit, QPlainTextEdit, QSpinBox, QComboBox {
    background: @input; border: 1px solid @border_strong; border-radius: 8px;
    padding: 7px 10px; selection-background-color: @accent; selection-color: #ffffff;
}
QPlainTextEdit { padding: 6px 8px; }
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus { border: 2px solid @accent_text; padding: 6px 9px; }
QPlainTextEdit:focus { padding: 5px 7px; }
QLineEdit:disabled, QPlainTextEdit:disabled { color: @muted; background: @window; }
QLineEdit[invalid="true"] { border: 2px solid @danger; padding: 6px 9px; }
QComboBox::drop-down { border: none; width: 24px; }
QComboBox QAbstractItemView { background: @surface; border: 1px solid @border; selection-background-color: @selection; selection-color: @text; }

QPushButton {
    background: @surface; color: @text; border: 1px solid @border_strong; border-radius: 8px;
    padding: 7px 14px; min-height: 20px;
}
QPushButton:hover { background: @hover; }
QPushButton:pressed { background: @border; }
QPushButton:focus { border: 2px solid @accent_text; padding: 6px 13px; }
QPushButton:disabled { color: @muted; background: @window; border-color: @border; }
QPushButton[variant="primary"] { background: @accent; color: #ffffff; border: 1px solid @accent; font-weight: 600; }
QPushButton[variant="primary"]:hover { background: @accent_hover; border-color: @accent_hover; }
QPushButton[variant="primary"]:focus { border: 2px solid @accent_text; }
QPushButton[variant="primary"]:disabled { background: @border; border-color: @border; color: @muted; }
QPushButton[variant="danger"] { background: transparent; color: @danger; border: 1px solid @danger; }
QPushButton[variant="danger"]:hover { background: @danger_bg; color: #ffffff; }
QPushButton[variant="ghost"] { background: transparent; border: 1px solid transparent; padding: 7px 10px; }
QPushButton[variant="ghost"]:hover { background: @hover; }
QPushButton[variant="ghost"]:focus { border: 2px solid @accent_text; padding: 6px 9px; }
QPushButton[variant="small"] { padding: 4px 10px; font-size: 13px; min-height: 16px; }
QPushButton[variant="small"]:focus { padding: 3px 9px; }

QCheckBox { spacing: 8px; }
QCheckBox:focus { color: @accent_text; }

QTableView {
    background: @surface; alternate-background-color: @surface; border: none;
    gridline-color: transparent; selection-background-color: @selection; selection-color: @text;
}
QTableView:focus { border: 2px solid @accent_text; }
QTableView::item { padding: 6px 8px; border-bottom: 1px solid @border; }
QTableView::item:hover { background: @hover; }
QTableView::item:selected { background: @selection; color: @text; }
QHeaderView::section {
    background: @surface; color: @muted; border: none; border-bottom: 1px solid @border;
    padding: 8px; font-size: 12px; font-weight: 600;
}

QProgressBar { background: @border; border: none; border-radius: 3px; max-height: 6px; min-height: 6px; text-align: center; }
QProgressBar::chunk { background: @accent; border-radius: 3px; }
QProgressBar[level="weak"]::chunk { background: @danger; }
QProgressBar[level="fair"]::chunk { background: @warning; }
QProgressBar[level="good"]::chunk { background: @accent_text; }
QProgressBar[level="strong"]::chunk { background: @success; }

QScrollArea { background: transparent; border: none; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: @border_strong; border-radius: 4px; min-height: 24px; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: @border_strong; border-radius: 4px; min-width: 24px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QSplitter::handle { background: @border; }
QStatusBar { background: @surface; border-top: 1px solid @border; color: @muted; }
QStatusBar QLabel { color: @muted; font-size: 13px; }
QMessageBox QLabel { font-size: 14px; }
)");

    const std::pair<const char*, const char*> vars[] = {
        {"@window", t.window},           {"@surface", t.surface},
        {"@input", t.input},             {"@border_strong", t.border_strong},
        {"@border", t.border},           {"@text", t.text},
        {"@muted", t.muted},             {"@accent_hover", t.accent_hover},
        {"@accent_text", t.accent_text}, {"@accent", t.accent},
        {"@danger_bg", t.danger_bg},     {"@danger", t.danger},
        {"@warning", t.warning},         {"@success", t.success},
        {"@selection", t.selection},     {"@hover", t.hover},
    };
    // Longer names first where one token is a prefix of another (ordered above).
    for (const auto& [name, value] : vars) qss.replace(QLatin1String(name), QLatin1String(value));
    return qss;
}

QPalette build_palette(const Tokens& t) {
    QPalette p;
    const QColor window(t.window), surface(t.surface), text(t.text), muted(t.muted);
    p.setColor(QPalette::Window, window);
    p.setColor(QPalette::WindowText, text);
    p.setColor(QPalette::Base, QColor(t.input));
    p.setColor(QPalette::AlternateBase, surface);
    p.setColor(QPalette::Text, text);
    p.setColor(QPalette::Button, surface);
    p.setColor(QPalette::ButtonText, text);
    p.setColor(QPalette::ToolTipBase, surface);
    p.setColor(QPalette::ToolTipText, text);
    p.setColor(QPalette::PlaceholderText, muted);
    p.setColor(QPalette::Highlight, QColor(t.accent));
    p.setColor(QPalette::HighlightedText, QColor("#ffffff"));
    p.setColor(QPalette::Link, QColor(t.accent_text));
    p.setColor(QPalette::Disabled, QPalette::Text, muted);
    p.setColor(QPalette::Disabled, QPalette::WindowText, muted);
    p.setColor(QPalette::Disabled, QPalette::ButtonText, muted);
    return p;
}

}  // namespace

void apply_theme(QApplication& app) {
    if (QStyle* fusion = QStyleFactory::create(QStringLiteral("Fusion"))) app.setStyle(fusion);
    // Decide light/dark from the desktop before our own palette overrides it.
    static const bool dark = prefers_dark(app);
    bool use_dark = dark;
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    const Qt::ColorScheme scheme = app.styleHints()->colorScheme();
    if (scheme != Qt::ColorScheme::Unknown) use_dark = (scheme == Qt::ColorScheme::Dark);
#endif
    const Tokens& t = use_dark ? kDark : kLight;
    app.setPalette(build_palette(t));
    app.setStyleSheet(build_stylesheet(t));
}

SecureString to_secure(const QString& text) {
    QByteArray utf8 = text.toUtf8();
    SecureString out(utf8.constData(), static_cast<std::size_t>(utf8.size()));
    if (!utf8.isEmpty()) sodium_memzero(utf8.data(), static_cast<std::size_t>(utf8.size()));
    return out;
}

QString to_qstring(const SecureString& s) {
    return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size()));
}

void set_style_property(QWidget* w, const char* name, const QString& value) {
    if (w->property(name).toString() == value) return;
    w->setProperty(name, value);
    w->style()->unpolish(w);
    w->style()->polish(w);
    w->update();
}

QPushButton* make_reveal_button(QLineEdit* edit, QWidget* parent) {
    auto* btn = new QPushButton(QObject::tr("Show"), parent);
    btn->setCheckable(true);
    btn->setProperty("variant", QStringLiteral("ghost"));
    btn->setAccessibleName(QObject::tr("Show password"));
    btn->setToolTip(QObject::tr("Show or hide the password"));
    QObject::connect(btn, &QPushButton::toggled, edit, [edit, btn](bool on) {
        edit->setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password);
        btn->setText(on ? QObject::tr("Hide") : QObject::tr("Show"));
        btn->setAccessibleName(on ? QObject::tr("Hide password") : QObject::tr("Show password"));
    });
    return btn;
}

StrengthMeter::StrengthMeter(QWidget* parent) : QWidget(parent) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(4);
    bar_ = new QProgressBar(this);
    bar_->setRange(0, 100);
    bar_->setTextVisible(false);
    bar_->setAccessibleName(tr("Password strength"));
    caption_ = new QLabel(this);
    caption_->setProperty("role", QStringLiteral("muted"));
    layout->addWidget(bar_);
    layout->addWidget(caption_);
    update_for(QString());
}

void StrengthMeter::update_for(const QString& password) {
    QByteArray utf8 = password.toUtf8();
    const double bits = CryptoEngine::estimate_entropy_bits(std::string_view(utf8.constData(), static_cast<std::size_t>(utf8.size())));
    if (!utf8.isEmpty()) sodium_memzero(utf8.data(), static_cast<std::size_t>(utf8.size()));

    QString level;
    QString label;
    if (password.isEmpty()) {
        level = QStringLiteral("weak");
        label = tr("Strength: not set");
    } else if (bits < 45) {
        level = QStringLiteral("weak");
        label = tr("Strength: weak");
    } else if (bits < 65) {
        level = QStringLiteral("fair");
        label = tr("Strength: fair");
    } else if (bits < 90) {
        level = QStringLiteral("good");
        label = tr("Strength: good");
    } else {
        level = QStringLiteral("strong");
        label = tr("Strength: strong");
    }
    if (!password.isEmpty()) label += tr(" (about %1 bits, estimate)").arg(static_cast<int>(std::lround(bits)));

    bar_->setValue(static_cast<int>(std::clamp(bits / 1.2, password.isEmpty() ? 0.0 : 6.0, 100.0)));
    set_style_property(bar_, "level", level);
    caption_->setText(label);
    bar_->setAccessibleDescription(label);
}

}  // namespace ui
