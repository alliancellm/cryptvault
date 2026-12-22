#ifndef CRYPTVAULT_ENTRY_DIALOG_HPP
#define CRYPTVAULT_ENTRY_DIALOG_HPP

#include "storage_manager.hpp"

#include <QDialog>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QSpinBox;

namespace ui {
class StrengthMeter;
}

// Modal dialog for creating or editing a single VaultRecord.
class EntryDialog : public QDialog {
    Q_OBJECT

public:
    explicit EntryDialog(QWidget* parent = nullptr, const VaultRecord* existing = nullptr);
    ~EntryDialog() override;

    // Valid only after exec() returns QDialog::Accepted.
    [[nodiscard]] VaultRecord record() const;

protected:
    void accept() override;

private:
    void generate_password();
    void clear_sensitive_inputs();

    std::string existing_uuid_;
    int64_t existing_created_at_ = 0;

    QLineEdit* title_edit_ = nullptr;
    QComboBox* category_combo_ = nullptr;
    QLineEdit* user_edit_ = nullptr;
    QLineEdit* pass_edit_ = nullptr;
    QSpinBox* length_spin_ = nullptr;
    QCheckBox* symbols_check_ = nullptr;
    ui::StrengthMeter* strength_meter_ = nullptr;
    QLineEdit* url_edit_ = nullptr;
    QPlainTextEdit* notes_edit_ = nullptr;
    QLabel* error_label_ = nullptr;
};

#endif
