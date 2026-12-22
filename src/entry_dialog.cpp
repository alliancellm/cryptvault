#include "entry_dialog.hpp"

#include "crypto_engine.hpp"
#include "ui_common.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

namespace {

QStringList default_categories() {
    return {QStringLiteral("General"),     QStringLiteral("Work"),
            QStringLiteral("Personal"),    QStringLiteral("Finance"),
            QStringLiteral("Development"), QStringLiteral("Social")};
}

}  // namespace

EntryDialog::EntryDialog(QWidget* parent, const VaultRecord* existing) : QDialog(parent) {
    const bool is_edit = (existing != nullptr);
    setWindowTitle(is_edit ? tr("Edit Entry") : tr("New Entry"));
    setModal(true);
    setMinimumWidth(480);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(20, 20, 20, 20);
    root->setSpacing(14);

    auto* heading = new QLabel(is_edit ? tr("Edit Vault Entry") : tr("Add Vault Entry"), this);
    heading->setProperty("role", QStringLiteral("heading"));
    root->addWidget(heading);

    auto* form = new QFormLayout();
    form->setSpacing(10);
    form->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    form->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);

    title_edit_ = new QLineEdit(this);
    title_edit_->setPlaceholderText(tr("e.g. GitHub, Bank Account"));
    title_edit_->setAccessibleName(tr("Title"));
    form->addRow(tr("Title *"), title_edit_);

    category_combo_ = new QComboBox(this);
    category_combo_->setEditable(true);
    category_combo_->addItems(default_categories());
    category_combo_->setAccessibleName(tr("Category"));
    form->addRow(tr("Category"), category_combo_);

    user_edit_ = new QLineEdit(this);
    user_edit_->setPlaceholderText(tr("username or email@example.com"));
    user_edit_->setAccessibleName(tr("Username"));
    form->addRow(tr("Username"), user_edit_);

    // Password input + show/hide
    auto* pass_block = new QVBoxLayout();
    pass_block->setSpacing(6);

    auto* pass_row = new QHBoxLayout();
    pass_row->setSpacing(6);
    pass_edit_ = new QLineEdit(this);
    pass_edit_->setEchoMode(QLineEdit::Password);
    pass_edit_->setPlaceholderText(tr("Password"));
    pass_edit_->setAccessibleName(tr("Password"));
    QPushButton* reveal_btn = ui::make_reveal_button(pass_edit_, this);
    pass_row->addWidget(pass_edit_, 1);
    pass_row->addWidget(reveal_btn);
    pass_block->addLayout(pass_row);

    // Generator controls
    auto* gen_row = new QHBoxLayout();
    gen_row->setSpacing(8);
    auto* gen_btn = new QPushButton(tr("Generate"), this);
    gen_btn->setProperty("variant", QStringLiteral("small"));
    gen_btn->setToolTip(tr("Generate a cryptographically random password"));
    length_spin_ = new QSpinBox(this);
    length_spin_->setRange(8, 64);
    length_spin_->setValue(20);
    length_spin_->setSuffix(tr(" chars"));
    length_spin_->setAccessibleName(tr("Generated password length"));
    symbols_check_ = new QCheckBox(tr("Symbols"), this);
    symbols_check_->setChecked(true);
    gen_row->addWidget(gen_btn);
    gen_row->addWidget(length_spin_);
    gen_row->addWidget(symbols_check_);
    gen_row->addStretch();
    pass_block->addLayout(gen_row);

    strength_meter_ = new ui::StrengthMeter(this);
    pass_block->addWidget(strength_meter_);
    form->addRow(tr("Password"), pass_block);

    url_edit_ = new QLineEdit(this);
    url_edit_->setPlaceholderText(tr("https://example.com"));
    url_edit_->setAccessibleName(tr("URL"));
    form->addRow(tr("URL"), url_edit_);

    notes_edit_ = new QPlainTextEdit(this);
    notes_edit_->setPlaceholderText(tr("Recovery codes, security questions, or additional details..."));
    notes_edit_->setMinimumHeight(88);
    notes_edit_->setMaximumHeight(160);
    notes_edit_->setTabChangesFocus(true);
    notes_edit_->setAccessibleName(tr("Notes"));
    form->addRow(tr("Notes"), notes_edit_);

    root->addLayout(form);

    error_label_ = new QLabel(this);
    error_label_->setProperty("role", QStringLiteral("error"));
    error_label_->setWordWrap(true);
    error_label_->hide();
    root->addWidget(error_label_);

    auto* buttons = new QHBoxLayout();
    buttons->addStretch();
    auto* cancel_btn = new QPushButton(tr("Cancel"), this);
    auto* save_btn = new QPushButton(is_edit ? tr("Save Changes") : tr("Save Entry"), this);
    save_btn->setProperty("variant", QStringLiteral("primary"));
    save_btn->setDefault(true);
    buttons->addWidget(cancel_btn);
    buttons->addWidget(save_btn);
    root->addLayout(buttons);

    if (existing) {
        existing_uuid_ = existing->uuid;
        existing_created_at_ = existing->created_at;
        title_edit_->setText(ui::to_qstring(existing->title));
        const QString cat = ui::to_qstring(existing->category);
        if (!cat.isEmpty()) {
            const int idx = category_combo_->findText(cat, Qt::MatchFixedString);
            if (idx >= 0) {
                category_combo_->setCurrentIndex(idx);
            } else {
                category_combo_->setCurrentText(cat);
            }
        }
        user_edit_->setText(ui::to_qstring(existing->username));
        pass_edit_->setText(ui::to_qstring(existing->password));
        url_edit_->setText(ui::to_qstring(existing->url));
        notes_edit_->setPlainText(ui::to_qstring(existing->notes));
        strength_meter_->update_for(pass_edit_->text());
    }

    connect(pass_edit_, &QLineEdit::textChanged, strength_meter_, &ui::StrengthMeter::update_for);
    connect(gen_btn, &QPushButton::clicked, this, &EntryDialog::generate_password);
    connect(title_edit_, &QLineEdit::textChanged, this, [this]() {
        ui::set_style_property(title_edit_, "invalid", QStringLiteral("false"));
        error_label_->hide();
    });
    connect(cancel_btn, &QPushButton::clicked, this, &QDialog::reject);
    connect(save_btn, &QPushButton::clicked, this, &EntryDialog::accept);

    title_edit_->setFocus();
}

EntryDialog::~EntryDialog() {
    clear_sensitive_inputs();
}

void EntryDialog::clear_sensitive_inputs() {
    if (pass_edit_) pass_edit_->clear();
    if (notes_edit_) notes_edit_->clear();
}

void EntryDialog::generate_password() {
    const SecureString pw = CryptoEngine::generate_password(
        static_cast<std::size_t>(length_spin_->value()), symbols_check_->isChecked());
    pass_edit_->setText(ui::to_qstring(pw));
}

void EntryDialog::accept() {
    if (title_edit_->text().trimmed().isEmpty()) {
        ui::set_style_property(title_edit_, "invalid", QStringLiteral("true"));
        error_label_->setText(tr("Title is required."));
        error_label_->show();
        title_edit_->setFocus();
        return;
    }
    QDialog::accept();
}

VaultRecord EntryDialog::record() const {
    VaultRecord r;
    r.uuid = existing_uuid_;
    r.created_at = existing_created_at_;
    r.title = ui::to_secure(title_edit_->text().trimmed());
    const QString cat = category_combo_->currentText().trimmed();
    r.category = ui::to_secure(cat.isEmpty() ? QStringLiteral("General") : cat);
    r.username = ui::to_secure(user_edit_->text().trimmed());
    r.password = ui::to_secure(pass_edit_->text());
    r.url = ui::to_secure(url_edit_->text().trimmed());
    r.notes = ui::to_secure(notes_edit_->toPlainText());
    return r;
}
