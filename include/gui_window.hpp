#ifndef GUI_WINDOW_HPP
#define GUI_WINDOW_HPP

#include <QMainWindow>
#include <QLineEdit>
#include <QPushButton>
#include <QLabel>
#include <QStackedWidget>
#include <QTextEdit>
#include <QTableWidget>
#include <QHeaderView>
#include <QSplitter>
#include "storage_manager.hpp"
#include "clipboard_manager.hpp"

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

private slots:
    void handle_login();
    void handle_generate_password();
    void handle_add_entry();
    void handle_search(const QString& text);
    void refresh_vault_table();

private:
    void setup_ui();
    QWidget* create_login_widget();
    QWidget* create_vault_widget();

    StorageManager storage_;
    ClipboardManager clipboard_;
    SecureString current_master_password_;
    std::vector<VaultRecord> cached_records_;

    QStackedWidget* stacked_widget_ = nullptr;
    QLineEdit* master_pass_input_ = nullptr;
    QLabel* login_status_label_ = nullptr;

    QLineEdit* search_input_ = nullptr;
    QTableWidget* records_table_ = nullptr;

    QLineEdit* title_input_ = nullptr;
    QLineEdit* user_input_ = nullptr;
    QLineEdit* pass_input_ = nullptr;
    QLineEdit* url_input_ = nullptr;
    QTextEdit* notes_input_ = nullptr;
    QLabel* vault_status_label_ = nullptr;
};

#endif
