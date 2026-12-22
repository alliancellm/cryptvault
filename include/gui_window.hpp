#ifndef CRYPTVAULT_GUI_WINDOW_HPP
#define CRYPTVAULT_GUI_WINDOW_HPP

#include "clipboard_manager.hpp"
#include "storage_manager.hpp"

#include <QAbstractTableModel>
#include <QFutureWatcher>
#include <QMainWindow>
#include <QTimer>

#include <vector>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QStackedWidget;
class QTableView;

namespace ui {
class StrengthMeter;
}

class EntryTableModel : public QAbstractTableModel {
    Q_OBJECT

public:
    // Holds display-only metadata so decrypted passwords and notes are never
    // duplicated outside MainWindow::all_records_.
    struct Row {
        std::string uuid;
        QString title;
        QString username;
        QString category;
    };

    explicit EntryTableModel(QObject* parent = nullptr);

    void set_rows(std::vector<Row> rows);
    void clear();

    [[nodiscard]] int rowCount(const QModelIndex& parent = {}) const override;
    [[nodiscard]] int columnCount(const QModelIndex& parent = {}) const override;
    [[nodiscard]] QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    [[nodiscard]] QVariant headerData(int section, Qt::Orientation orientation, int role) const override;

    [[nodiscard]] std::string uuid_at(int row) const;
    [[nodiscard]] int row_for_uuid(const std::string& uuid) const;

private:
    std::vector<Row> rows_;
};

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;
    void closeEvent(QCloseEvent* event) override;

private:
    struct AuthOutcome {
        VaultStatus status = VaultStatus::Internal;
        std::string error;
        bool created = false;
    };

    QWidget* build_auth_page();
    QWidget* build_vault_page();

    void set_vault_path(const QString& path);
    void update_auth_mode();
    void start_auth();
    void finish_auth();
    void choose_existing_vault();
    void choose_new_vault();

    void lock_vault(const QString& reason = {});
    void reload_entries(const std::string& select_uuid = {});
    void apply_filters(const std::string& select_uuid = {});
    void show_entry_details(const VaultRecord* rec);

    void handle_add_entry();
    void handle_edit_selected();
    void handle_delete_selected();
    void handle_copy_username();
    void handle_copy_password();
    void handle_copy_url();

    const VaultRecord* find_record(const std::string& uuid) const;
    const VaultRecord* selected_record() const;
    void reset_inactivity_timer();
    static QString default_vault_path();

    StorageManager storage_;
    ClipboardManager clipboard_;
    std::vector<VaultRecord> all_records_;
    QString vault_path_;
    bool create_mode_ = false;
    bool detail_password_visible_ = false;
    bool closing_ = false;

    QFutureWatcher<AuthOutcome> auth_watcher_;
    QTimer inactivity_timer_;

    QStackedWidget* pages_ = nullptr;

    // Auth page widgets
    QLabel* auth_heading_ = nullptr;
    QLabel* auth_subtitle_ = nullptr;
    QLabel* vault_path_label_ = nullptr;
    QLineEdit* master_pass_edit_ = nullptr;
    QWidget* confirm_group_ = nullptr;
    QLineEdit* confirm_pass_edit_ = nullptr;
    ui::StrengthMeter* master_strength_ = nullptr;
    QPushButton* auth_submit_btn_ = nullptr;
    QPushButton* browse_btn_ = nullptr;
    QPushButton* new_vault_btn_ = nullptr;
    QLabel* auth_status_label_ = nullptr;

    // Vault page widgets
    QLineEdit* search_edit_ = nullptr;
    QComboBox* category_filter_ = nullptr;
    QStackedWidget* list_stack_ = nullptr;
    QLabel* list_empty_label_ = nullptr;
    QTableView* table_view_ = nullptr;
    EntryTableModel* table_model_ = nullptr;

    // Detail pane widgets
    QStackedWidget* detail_stack_ = nullptr;
    QLabel* detail_title_ = nullptr;
    QLabel* detail_category_ = nullptr;
    QLabel* detail_user_ = nullptr;
    QLabel* detail_pass_ = nullptr;
    QPushButton* detail_reveal_btn_ = nullptr;
    QLabel* detail_url_ = nullptr;
    QPushButton* detail_copy_url_btn_ = nullptr;
    QWidget* detail_notes_group_ = nullptr;
    QPlainTextEdit* detail_notes_ = nullptr;
    QLabel* detail_meta_ = nullptr;

    // Status bar widgets
    QLabel* status_msg_label_ = nullptr;
    QLabel* clipboard_label_ = nullptr;
    QPushButton* clipboard_clear_btn_ = nullptr;
};

#endif
