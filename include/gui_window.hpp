#pragma once

#include <QMainWindow>
#include <QStackedWidget>
#include <QLineEdit>
#include <QPushButton>
#include <QLabel>
#include <QTableWidget>
#include <QTextEdit>
#include <QPropertyAnimation>
#include <QGraphicsOpacityEffect>
#include <QEasingCurve>
#include <vector>

#include "crypto_engine.hpp"
#include "storage_manager.hpp"
#include "clipboard_manager.hpp"

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

private:
    void setup_ui();
    void apply_modern_theme();
    QWidget* create_login_widget();
    QWidget* create_vault_widget();

    void switch_page_animated(int index);
    void shake_widget(QWidget* widget);

    void handle_login();
    void refresh_vault_table();
    void handle_search(const QString& filter_text);
    void handle_generate_password();
    void handle_add_entry();

    QStackedWidget* stacked_widget_{nullptr};
    QLineEdit* master_pass_input_{nullptr};
    QLabel* login_status_label_{nullptr};
    QLineEdit* search_input_{nullptr};
    QTableWidget* records_table_{nullptr};
    QLineEdit* title_input_{nullptr};
    QLineEdit* user_input_{nullptr};
    QLineEdit* pass_input_{nullptr};
    QLineEdit* url_input_{nullptr};
    QTextEdit* notes_input_{nullptr};
    QLabel* vault_status_label_{nullptr};

    SecureString current_master_password_;
    StorageManager storage_;
    ClipboardManager clipboard_;
    std::vector<VaultRecord> cached_records_;
};