#include "gui_window.hpp"

#include "entry_dialog.hpp"
#include "ui_common.hpp"

#include <QApplication>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QShortcut>
#include <QSplitter>
#include <QStackedWidget>
#include <QStandardPaths>
#include <QStatusBar>
#include <QTableView>
#include <QVBoxLayout>
#include <QtConcurrent/QtConcurrentRun>

#include <sys/stat.h>

#include <set>

namespace {

constexpr int kAutoLockMs = 5 * 60 * 1000;  // 5 minutes
constexpr std::chrono::seconds kClipboardTimeout(30);

QString format_timestamp(int64_t unix_sec) {
    if (unix_sec <= 0) return QStringLiteral("—");
    return QDateTime::fromSecsSinceEpoch(unix_sec).toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm"));
}

QFrame* make_separator(QWidget* parent) {
    auto* sep = new QFrame(parent);
    sep->setProperty("role", QStringLiteral("separator"));
    return sep;
}

}  // namespace

// ----------------------------------------------------------- EntryTableModel

EntryTableModel::EntryTableModel(QObject* parent) : QAbstractTableModel(parent) {}

void EntryTableModel::set_rows(std::vector<Row> rows) {
    beginResetModel();
    rows_ = std::move(rows);
    endResetModel();
}

void EntryTableModel::clear() {
    beginResetModel();
    rows_.clear();
    endResetModel();
}

int EntryTableModel::rowCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : static_cast<int>(rows_.size());
}

int EntryTableModel::columnCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : 3;
}

QVariant EntryTableModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= static_cast<int>(rows_.size())) {
        return {};
    }
    const Row& r = rows_[static_cast<std::size_t>(index.row())];
    if (role == Qt::DisplayRole) {
        switch (index.column()) {
            case 0: return r.title;
            case 1: return r.username;
            case 2: return r.category;
            default: return {};
        }
    }
    return {};
}

QVariant EntryTableModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    switch (section) {
        case 0: return tr("Title");
        case 1: return tr("Username");
        case 2: return tr("Category");
        default: return {};
    }
}

std::string EntryTableModel::uuid_at(int row) const {
    if (row < 0 || row >= static_cast<int>(rows_.size())) return {};
    return rows_[static_cast<std::size_t>(row)].uuid;
}

int EntryTableModel::row_for_uuid(const std::string& uuid) const {
    for (std::size_t i = 0; i < rows_.size(); ++i) {
        if (rows_[i].uuid == uuid) return static_cast<int>(i);
    }
    return -1;
}

// ---------------------------------------------------------------- MainWindow

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent), clipboard_(this) {
    setWindowTitle(QStringLiteral("CryptVault"));
    setMinimumSize(720, 500);
    resize(1020, 660);

    pages_ = new QStackedWidget(this);
    pages_->addWidget(build_auth_page());
    pages_->addWidget(build_vault_page());
    setCentralWidget(pages_);

    // Status bar
    status_msg_label_ = new QLabel(tr("Locked"), this);
    clipboard_label_ = new QLabel(this);
    clipboard_label_->hide();
    clipboard_clear_btn_ = new QPushButton(tr("Clear now"), this);
    clipboard_clear_btn_->setProperty("variant", QStringLiteral("small"));
    clipboard_clear_btn_->hide();

    statusBar()->setSizeGripEnabled(false);
    statusBar()->addWidget(status_msg_label_, 1);
    statusBar()->addPermanentWidget(clipboard_label_);
    statusBar()->addPermanentWidget(clipboard_clear_btn_);

    connect(clipboard_clear_btn_, &QPushButton::clicked, &clipboard_, &ClipboardManager::clear_now);
    connect(&clipboard_, &ClipboardManager::countdown, this, [this](int secs) {
        if (secs > 0) {
            clipboard_label_->setText(tr("Clipboard clears in %1s").arg(secs));
            clipboard_label_->show();
            clipboard_clear_btn_->show();
        } else {
            clipboard_label_->hide();
            clipboard_clear_btn_->hide();
            if (storage_.is_open()) status_msg_label_->setText(tr("Clipboard cleared."));
        }
    });

    connect(&auth_watcher_, &QFutureWatcher<AuthOutcome>::finished, this, &MainWindow::finish_auth);

    inactivity_timer_.setInterval(kAutoLockMs);
    inactivity_timer_.setSingleShot(true);
    connect(&inactivity_timer_, &QTimer::timeout, this, [this]() {
        if (storage_.is_open()) lock_vault(tr("Vault locked automatically after 5 minutes of inactivity."));
    });
    qApp->installEventFilter(this);

    // Keyboard shortcuts
    auto* sc_new = new QShortcut(QKeySequence::New, this);
    connect(sc_new, &QShortcut::activated, this, [this]() {
        if (storage_.is_open()) handle_add_entry();
    });
    auto* sc_find = new QShortcut(QKeySequence::Find, this);
    connect(sc_find, &QShortcut::activated, this, [this]() {
        if (storage_.is_open()) {
            search_edit_->setFocus();
            search_edit_->selectAll();
        }
    });
    auto* sc_lock = new QShortcut(QKeySequence(QStringLiteral("Ctrl+L")), this);
    connect(sc_lock, &QShortcut::activated, this, [this]() {
        if (storage_.is_open()) lock_vault(tr("Vault locked."));
    });
    auto* sc_copy_pass = new QShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+C")), this);
    connect(sc_copy_pass, &QShortcut::activated, this, [this]() {
        if (storage_.is_open()) handle_copy_password();
    });
    auto* sc_copy_user = new QShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+U")), this);
    connect(sc_copy_user, &QShortcut::activated, this, [this]() {
        if (storage_.is_open()) handle_copy_username();
    });

    set_vault_path(default_vault_path());
}

MainWindow::~MainWindow() {
    clipboard_.clear_now();
    all_records_.clear();
    storage_.close();
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event) {
    if (storage_.is_open()) {
        switch (event->type()) {
            case QEvent::KeyPress:
            case QEvent::MouseButtonPress:
            case QEvent::Wheel:
                reset_inactivity_timer();
                break;
            default:
                break;
        }
    }
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::closeEvent(QCloseEvent* event) {
    closing_ = true;
    auth_watcher_.disconnect(this);
    if (auth_watcher_.isRunning()) {
        auth_watcher_.waitForFinished();
    }
    clipboard_.clear_now();
    all_records_.clear();
    table_model_->clear();
    storage_.close();
    QMainWindow::closeEvent(event);
}

QString MainWindow::default_vault_path() {
    QString dir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (dir.isEmpty()) dir = QDir::homePath() + QStringLiteral("/.local/share/CryptVault");
    QDir().mkpath(dir);
    ::chmod(dir.toUtf8().constData(), 0700);
    return dir + QStringLiteral("/vault.db");
}

// ----------------------------------------------------------------- Auth Page

QWidget* MainWindow::build_auth_page() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("page"));
    auto* outer = new QVBoxLayout(page);
    outer->setContentsMargins(24, 24, 24, 24);
    outer->addStretch(1);

    auto* center = new QHBoxLayout();
    center->addStretch(1);

    auto* card = new QFrame(page);
    card->setProperty("role", QStringLiteral("card"));
    card->setMinimumWidth(360);
    card->setMaximumWidth(460);

    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(28, 28, 28, 28);
    layout->setSpacing(14);

    auth_heading_ = new QLabel(tr("Unlock CryptVault"), card);
    auth_heading_->setProperty("role", QStringLiteral("title"));
    layout->addWidget(auth_heading_);

    auth_subtitle_ = new QLabel(tr("Enter your master password to decrypt the local vault."), card);
    auth_subtitle_->setProperty("role", QStringLiteral("muted"));
    auth_subtitle_->setWordWrap(true);
    layout->addWidget(auth_subtitle_);

    // Vault file selector
    auto* file_label = new QLabel(tr("VAULT FILE"), card);
    file_label->setProperty("role", QStringLiteral("field"));
    layout->addWidget(file_label);

    vault_path_label_ = new QLabel(card);
    vault_path_label_->setProperty("role", QStringLiteral("muted"));
    vault_path_label_->setWordWrap(true);
    vault_path_label_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(vault_path_label_);

    auto* file_btns = new QHBoxLayout();
    file_btns->setSpacing(8);
    browse_btn_ = new QPushButton(tr("Open Vault..."), card);
    browse_btn_->setProperty("variant", QStringLiteral("small"));
    new_vault_btn_ = new QPushButton(tr("Create New..."), card);
    new_vault_btn_->setProperty("variant", QStringLiteral("small"));
    file_btns->addWidget(browse_btn_);
    file_btns->addWidget(new_vault_btn_);
    file_btns->addStretch();
    layout->addLayout(file_btns);

    layout->addWidget(make_separator(card));

    // Master password
    auto* pass_label = new QLabel(tr("MASTER PASSWORD"), card);
    pass_label->setProperty("role", QStringLiteral("field"));
    layout->addWidget(pass_label);

    auto* pass_row = new QHBoxLayout();
    pass_row->setSpacing(6);
    master_pass_edit_ = new QLineEdit(card);
    master_pass_edit_->setEchoMode(QLineEdit::Password);
    master_pass_edit_->setPlaceholderText(tr("Enter master password"));
    master_pass_edit_->setAccessibleName(tr("Master password"));
    pass_row->addWidget(master_pass_edit_, 1);
    pass_row->addWidget(ui::make_reveal_button(master_pass_edit_, card));
    layout->addLayout(pass_row);

    // Confirm password + strength meter (shown only in create mode)
    confirm_group_ = new QWidget(card);
    auto* confirm_layout = new QVBoxLayout(confirm_group_);
    confirm_layout->setContentsMargins(0, 0, 0, 0);
    confirm_layout->setSpacing(8);

    master_strength_ = new ui::StrengthMeter(confirm_group_);
    confirm_layout->addWidget(master_strength_);

    auto* confirm_label = new QLabel(tr("CONFIRM MASTER PASSWORD"), confirm_group_);
    confirm_label->setProperty("role", QStringLiteral("field"));
    confirm_layout->addWidget(confirm_label);

    confirm_pass_edit_ = new QLineEdit(confirm_group_);
    confirm_pass_edit_->setEchoMode(QLineEdit::Password);
    confirm_pass_edit_->setPlaceholderText(tr("Re-enter master password"));
    confirm_pass_edit_->setAccessibleName(tr("Confirm master password"));
    confirm_layout->addWidget(confirm_pass_edit_);

    layout->addWidget(confirm_group_);

    auth_submit_btn_ = new QPushButton(tr("Unlock Vault"), card);
    auth_submit_btn_->setProperty("variant", QStringLiteral("primary"));
    layout->addWidget(auth_submit_btn_);

    auth_status_label_ = new QLabel(card);
    auth_status_label_->setProperty("role", QStringLiteral("muted"));
    auth_status_label_->setWordWrap(true);
    auth_status_label_->hide();
    layout->addWidget(auth_status_label_);

    center->addWidget(card, 1);
    center->addStretch(1);
    outer->addLayout(center);
    outer->addStretch(1);

    connect(browse_btn_, &QPushButton::clicked, this, &MainWindow::choose_existing_vault);
    connect(new_vault_btn_, &QPushButton::clicked, this, &MainWindow::choose_new_vault);
    connect(auth_submit_btn_, &QPushButton::clicked, this, &MainWindow::start_auth);
    connect(master_pass_edit_, &QLineEdit::returnPressed, this, [this]() {
        if (create_mode_) {
            confirm_pass_edit_->setFocus();
        } else {
            start_auth();
        }
    });
    connect(confirm_pass_edit_, &QLineEdit::returnPressed, this, &MainWindow::start_auth);
    connect(master_pass_edit_, &QLineEdit::textChanged, master_strength_, &ui::StrengthMeter::update_for);

    return page;
}

// ---------------------------------------------------------------- Vault Page

QWidget* MainWindow::build_vault_page() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("page"));
    auto* root = new QVBoxLayout(page);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    // Top toolbar
    auto* toolbar = new QFrame(page);
    toolbar->setProperty("role", QStringLiteral("toolbar"));
    auto* tb_layout = new QHBoxLayout(toolbar);
    tb_layout->setContentsMargins(16, 10, 16, 10);
    tb_layout->setSpacing(10);

    auto* brand = new QLabel(QStringLiteral("CryptVault"), toolbar);
    brand->setProperty("role", QStringLiteral("brand"));
    tb_layout->addWidget(brand);

    search_edit_ = new QLineEdit(toolbar);
    search_edit_->setPlaceholderText(tr("Search title, username, URL... (Ctrl+F)"));
    search_edit_->setClearButtonEnabled(true);
    search_edit_->setAccessibleName(tr("Search entries"));
    tb_layout->addWidget(search_edit_, 1);

    category_filter_ = new QComboBox(toolbar);
    category_filter_->setMinimumWidth(130);
    category_filter_->addItem(tr("All Categories"));
    category_filter_->setAccessibleName(tr("Filter by category"));
    tb_layout->addWidget(category_filter_);

    auto* add_btn = new QPushButton(tr("+ New Entry"), toolbar);
    add_btn->setProperty("variant", QStringLiteral("primary"));
    add_btn->setToolTip(tr("Add a new vault entry (Ctrl+N)"));
    tb_layout->addWidget(add_btn);

    auto* lock_btn = new QPushButton(tr("Lock"), toolbar);
    lock_btn->setToolTip(tr("Lock the vault and wipe keys from memory (Ctrl+L)"));
    tb_layout->addWidget(lock_btn);

    root->addWidget(toolbar);

    // Main horizontal splitter
    auto* splitter = new QSplitter(Qt::Horizontal, page);
    splitter->setChildrenCollapsible(false);

    // Left: table or empty state
    list_stack_ = new QStackedWidget(splitter);

    auto* empty_wrap = new QWidget(list_stack_);
    auto* empty_layout = new QVBoxLayout(empty_wrap);
    empty_layout->setContentsMargins(24, 24, 24, 24);
    empty_layout->addStretch(1);
    list_empty_label_ = new QLabel(tr("No entries yet.\nClick \"+ New Entry\" to add your first password."), empty_wrap);
    list_empty_label_->setProperty("role", QStringLiteral("muted"));
    list_empty_label_->setAlignment(Qt::AlignCenter);
    list_empty_label_->setWordWrap(true);
    empty_layout->addWidget(list_empty_label_);
    empty_layout->addStretch(1);
    list_stack_->addWidget(empty_wrap);

    table_model_ = new EntryTableModel(this);
    table_view_ = new QTableView(list_stack_);
    table_view_->setModel(table_model_);
    table_view_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_view_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_view_->setAlternatingRowColors(false);
    table_view_->setShowGrid(false);
    table_view_->verticalHeader()->hide();
    table_view_->verticalHeader()->setDefaultSectionSize(38);
    table_view_->horizontalHeader()->setStretchLastSection(false);
    table_view_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    table_view_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    table_view_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    table_view_->setAccessibleName(tr("Vault entries"));
    list_stack_->addWidget(table_view_);

    splitter->addWidget(list_stack_);

    // Right: detail inspector
    detail_stack_ = new QStackedWidget(splitter);

    auto* no_sel = new QWidget(detail_stack_);
    auto* no_sel_layout = new QVBoxLayout(no_sel);
    no_sel_layout->addStretch(1);
    auto* no_sel_lbl = new QLabel(tr("Select an entry to inspect or copy credentials."), no_sel);
    no_sel_lbl->setProperty("role", QStringLiteral("muted"));
    no_sel_lbl->setAlignment(Qt::AlignCenter);
    no_sel_lbl->setWordWrap(true);
    no_sel_layout->addWidget(no_sel_lbl);
    no_sel_layout->addStretch(1);
    detail_stack_->addWidget(no_sel);

    auto* scroll = new QScrollArea(detail_stack_);
    scroll->setWidgetResizable(true);
    auto* detail_wrap = new QWidget(scroll);
    auto* detail_outer = new QVBoxLayout(detail_wrap);
    detail_outer->setContentsMargins(16, 16, 16, 16);

    auto* detail_card = new QFrame(detail_wrap);
    detail_card->setProperty("role", QStringLiteral("card"));
    auto* dl = new QVBoxLayout(detail_card);
    dl->setContentsMargins(20, 20, 20, 20);
    dl->setSpacing(14);

    // Header: title + category chip
    auto* head_row = new QHBoxLayout();
    detail_title_ = new QLabel(detail_card);
    detail_title_->setProperty("role", QStringLiteral("heading"));
    detail_title_->setWordWrap(true);
    detail_category_ = new QLabel(detail_card);
    detail_category_->setProperty("role", QStringLiteral("chip"));
    head_row->addWidget(detail_title_, 1);
    head_row->addWidget(detail_category_, 0, Qt::AlignTop);
    dl->addLayout(head_row);
    dl->addWidget(make_separator(detail_card));

    // Username
    auto* user_lbl = new QLabel(tr("USERNAME"), detail_card);
    user_lbl->setProperty("role", QStringLiteral("field"));
    dl->addWidget(user_lbl);
    auto* user_row = new QHBoxLayout();
    detail_user_ = new QLabel(detail_card);
    detail_user_->setProperty("role", QStringLiteral("value"));
    detail_user_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    detail_user_->setWordWrap(true);
    auto* copy_user_btn = new QPushButton(tr("Copy"), detail_card);
    copy_user_btn->setProperty("variant", QStringLiteral("small"));
    user_row->addWidget(detail_user_, 1);
    user_row->addWidget(copy_user_btn);
    dl->addLayout(user_row);

    // Password
    auto* pass_lbl = new QLabel(tr("PASSWORD"), detail_card);
    pass_lbl->setProperty("role", QStringLiteral("field"));
    dl->addWidget(pass_lbl);
    auto* pass_row = new QHBoxLayout();
    detail_pass_ = new QLabel(detail_card);
    detail_pass_->setProperty("role", QStringLiteral("secret"));
    detail_pass_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    detail_pass_->setWordWrap(true);
    detail_reveal_btn_ = new QPushButton(tr("Show"), detail_card);
    detail_reveal_btn_->setCheckable(true);
    detail_reveal_btn_->setProperty("variant", QStringLiteral("small"));
    auto* copy_pass_btn = new QPushButton(tr("Copy"), detail_card);
    copy_pass_btn->setProperty("variant", QStringLiteral("small"));
    pass_row->addWidget(detail_pass_, 1);
    pass_row->addWidget(detail_reveal_btn_);
    pass_row->addWidget(copy_pass_btn);
    dl->addLayout(pass_row);

    // URL
    auto* url_lbl = new QLabel(tr("URL"), detail_card);
    url_lbl->setProperty("role", QStringLiteral("field"));
    dl->addWidget(url_lbl);
    auto* url_row = new QHBoxLayout();
    detail_url_ = new QLabel(detail_card);
    detail_url_->setProperty("role", QStringLiteral("value"));
    detail_url_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    detail_url_->setWordWrap(true);
    detail_copy_url_btn_ = new QPushButton(tr("Copy"), detail_card);
    detail_copy_url_btn_->setProperty("variant", QStringLiteral("small"));
    url_row->addWidget(detail_url_, 1);
    url_row->addWidget(detail_copy_url_btn_);
    dl->addLayout(url_row);

    // Notes
    detail_notes_group_ = new QWidget(detail_card);
    auto* nl = new QVBoxLayout(detail_notes_group_);
    nl->setContentsMargins(0, 0, 0, 0);
    nl->setSpacing(6);
    auto* notes_lbl = new QLabel(tr("NOTES"), detail_notes_group_);
    notes_lbl->setProperty("role", QStringLiteral("field"));
    detail_notes_ = new QPlainTextEdit(detail_notes_group_);
    detail_notes_->setReadOnly(true);
    detail_notes_->setMaximumHeight(140);
    nl->addWidget(notes_lbl);
    nl->addWidget(detail_notes_);
    dl->addWidget(detail_notes_group_);

    dl->addWidget(make_separator(detail_card));

    detail_meta_ = new QLabel(detail_card);
    detail_meta_->setProperty("role", QStringLiteral("muted"));
    dl->addWidget(detail_meta_);

    auto* action_row = new QHBoxLayout();
    auto* edit_btn = new QPushButton(tr("Edit"), detail_card);
    auto* del_btn = new QPushButton(tr("Delete"), detail_card);
    del_btn->setProperty("variant", QStringLiteral("danger"));
    action_row->addWidget(edit_btn);
    action_row->addStretch();
    action_row->addWidget(del_btn);
    dl->addLayout(action_row);

    detail_outer->addWidget(detail_card);
    detail_outer->addStretch(1);
    scroll->setWidget(detail_wrap);
    detail_stack_->addWidget(scroll);

    splitter->addWidget(detail_stack_);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    splitter->setSizes({560, 420});

    root->addWidget(splitter, 1);

    // Wiring
    connect(add_btn, &QPushButton::clicked, this, &MainWindow::handle_add_entry);
    connect(lock_btn, &QPushButton::clicked, this, [this]() { lock_vault(tr("Vault locked.")); });
    connect(search_edit_, &QLineEdit::textChanged, this, [this]() { apply_filters(); });
    connect(category_filter_, &QComboBox::currentIndexChanged, this, [this]() { apply_filters(); });
    connect(table_view_->selectionModel(), &QItemSelectionModel::currentRowChanged, this,
            [this](const QModelIndex& cur, const QModelIndex&) {
                detail_password_visible_ = false;
                detail_reveal_btn_->setChecked(false);
                show_entry_details(cur.isValid() ? find_record(table_model_->uuid_at(cur.row())) : nullptr);
            });
    connect(table_view_, &QTableView::doubleClicked, this, [this]() { handle_edit_selected(); });
    connect(detail_reveal_btn_, &QPushButton::toggled, this, [this](bool on) {
        detail_password_visible_ = on;
        detail_reveal_btn_->setText(on ? tr("Hide") : tr("Show"));
        show_entry_details(selected_record());
    });
    connect(copy_user_btn, &QPushButton::clicked, this, &MainWindow::handle_copy_username);
    connect(copy_pass_btn, &QPushButton::clicked, this, &MainWindow::handle_copy_password);
    connect(detail_copy_url_btn_, &QPushButton::clicked, this, &MainWindow::handle_copy_url);
    connect(edit_btn, &QPushButton::clicked, this, &MainWindow::handle_edit_selected);
    connect(del_btn, &QPushButton::clicked, this, &MainWindow::handle_delete_selected);

    return page;
}

// ------------------------------------------------------------- Auth Actions

void MainWindow::set_vault_path(const QString& path) {
    vault_path_ = path;
    vault_path_label_->setText(path);
    update_auth_mode();
}

void MainWindow::update_auth_mode() {
    create_mode_ = !StorageManager::vault_exists(vault_path_.toStdString());
    confirm_group_->setVisible(create_mode_);
    if (create_mode_) {
        auth_heading_->setText(tr("Create New Vault"));
        auth_subtitle_->setText(tr("Choose a strong master password. It cannot be recovered if lost."));
        auth_submit_btn_->setText(tr("Create Vault"));
    } else {
        auth_heading_->setText(tr("Unlock CryptVault"));
        auth_subtitle_->setText(tr("Enter your master password to decrypt the local vault."));
        auth_submit_btn_->setText(tr("Unlock Vault"));
    }
    master_pass_edit_->clear();
    confirm_pass_edit_->clear();
    auth_status_label_->hide();
    master_pass_edit_->setFocus();
}

void MainWindow::choose_existing_vault() {
    const QString start_dir = QFileInfo(vault_path_).absolutePath();
    const QString chosen = QFileDialog::getOpenFileName(
        this, tr("Open Existing Vault"), start_dir, tr("Vault Databases (*.db);;All Files (*)"));
    if (!chosen.isEmpty()) set_vault_path(chosen);
}

void MainWindow::choose_new_vault() {
    const QString start_dir = QFileInfo(vault_path_).absolutePath();
    const QString chosen = QFileDialog::getSaveFileName(
        this, tr("Create New Vault"), start_dir + QStringLiteral("/new_vault.db"),
        tr("Vault Databases (*.db);;All Files (*)"));
    if (chosen.isEmpty()) return;
    if (StorageManager::vault_exists(chosen.toStdString())) {
        QMessageBox::warning(this, tr("File Already Exists"),
                             tr("Refusing to overwrite an existing vault file. Choose a new filename."));
        return;
    }
    set_vault_path(chosen);
}

void MainWindow::start_auth() {
    if (auth_watcher_.isRunning()) return;

    QString pw_text = master_pass_edit_->text();
    if (pw_text.isEmpty()) {
        ui::set_style_property(auth_status_label_, "role", QStringLiteral("error"));
        auth_status_label_->setText(tr("Master password cannot be empty."));
        auth_status_label_->show();
        master_pass_edit_->setFocus();
        return;
    }
    if (create_mode_) {
        if (pw_text.size() < 8) {
            pw_text.fill(QChar(0));
            ui::set_style_property(auth_status_label_, "role", QStringLiteral("error"));
            auth_status_label_->setText(tr("Use at least 8 characters for the master password."));
            auth_status_label_->show();
            master_pass_edit_->setFocus();
            return;
        }
        QString confirm_text = confirm_pass_edit_->text();
        const bool match = (pw_text == confirm_text);
        confirm_text.fill(QChar(0));
        if (!match) {
            pw_text.fill(QChar(0));
            ui::set_style_property(auth_status_label_, "role", QStringLiteral("error"));
            auth_status_label_->setText(tr("Passwords do not match."));
            auth_status_label_->show();
            confirm_pass_edit_->setFocus();
            return;
        }
    }

    SecureString password = ui::to_secure(pw_text);
    pw_text.fill(QChar(0));
    master_pass_edit_->clear();
    confirm_pass_edit_->clear();

    master_pass_edit_->setEnabled(false);
    confirm_pass_edit_->setEnabled(false);
    auth_submit_btn_->setEnabled(false);
    browse_btn_->setEnabled(false);
    new_vault_btn_->setEnabled(false);
    ui::set_style_property(auth_status_label_, "role", QStringLiteral("muted"));
    auth_status_label_->setText(create_mode_ ? tr("Deriving key and creating encrypted vault...")
                                             : tr("Deriving key and unlocking vault..."));
    auth_status_label_->show();

    const std::string path = vault_path_.toStdString();
    const bool do_create = create_mode_;

    auth_watcher_.setFuture(QtConcurrent::run([this, path, pw = std::move(password), do_create]() mutable {
        AuthOutcome out;
        out.created = do_create;
        out.status = do_create ? storage_.create_vault(path, pw) : storage_.open_vault(path, pw);
        if (out.status != VaultStatus::Ok) out.error = storage_.last_error();
        pw.clear();
        return out;
    }));
}

void MainWindow::finish_auth() {
    if (closing_) return;
    const AuthOutcome out = auth_watcher_.result();

    master_pass_edit_->setEnabled(true);
    confirm_pass_edit_->setEnabled(true);
    auth_submit_btn_->setEnabled(true);
    browse_btn_->setEnabled(true);
    new_vault_btn_->setEnabled(true);

    if (out.status != VaultStatus::Ok) {
        ui::set_style_property(auth_status_label_, "role", QStringLiteral("error"));
        auth_status_label_->setText(QString::fromStdString(
            out.error.empty() ? std::string(vault_status_message(out.status)) : out.error));
        auth_status_label_->show();
        master_pass_edit_->setFocus();
        return;
    }

    auth_status_label_->hide();
    pages_->setCurrentIndex(1);
    reload_entries();
    reset_inactivity_timer();
    status_msg_label_->setText(out.created ? tr("New encrypted vault created.") : tr("Vault unlocked."));
}

void MainWindow::lock_vault(const QString& reason) {
    inactivity_timer_.stop();
    clipboard_.clear_now();
    all_records_.clear();
    table_model_->clear();
    detail_password_visible_ = false;
    detail_reveal_btn_->blockSignals(true);
    detail_reveal_btn_->setChecked(false);
    detail_reveal_btn_->setText(tr("Show"));
    detail_reveal_btn_->blockSignals(false);
    detail_title_->clear();
    detail_category_->clear();
    detail_user_->clear();
    detail_pass_->clear();
    detail_url_->clear();
    detail_notes_->clear();
    detail_meta_->clear();
    detail_stack_->setCurrentIndex(0);
    search_edit_->clear();
    category_filter_->blockSignals(true);
    category_filter_->clear();
    category_filter_->addItem(tr("All Categories"));
    category_filter_->setCurrentIndex(0);
    category_filter_->blockSignals(false);
    storage_.close();

    pages_->setCurrentIndex(0);
    update_auth_mode();
    if (!reason.isEmpty()) {
        ui::set_style_property(auth_status_label_, "role", QStringLiteral("muted"));
        auth_status_label_->setText(reason);
        auth_status_label_->show();
        status_msg_label_->setText(reason);
    } else {
        status_msg_label_->setText(tr("Locked"));
    }
}

// ------------------------------------------------------------ Vault Actions

void MainWindow::reload_entries(const std::string& select_uuid) {
    std::size_t skipped = 0;
    const VaultStatus st = storage_.load_entries(all_records_, &skipped);
    if (st != VaultStatus::Ok) {
        status_msg_label_->setText(tr("Failed to load entries: %1").arg(QString::fromStdString(storage_.last_error())));
        return;
    }
    if (skipped > 0) {
        status_msg_label_->setText(
            tr("Warning: %1 corrupted or tampered entry(ies) could not be decrypted and were skipped.")
                .arg(static_cast<qulonglong>(skipped)));
    }

    // Refresh category dropdown while preserving current selection.
    const QString prev_cat = category_filter_->currentText();
    std::set<QString> categories;
    for (const auto& r : all_records_) {
        const QString c = ui::to_qstring(r.category);
        if (!c.isEmpty()) categories.insert(c);
    }
    category_filter_->blockSignals(true);
    category_filter_->clear();
    category_filter_->addItem(tr("All Categories"));
    for (const QString& c : categories) category_filter_->addItem(c);
    const int idx = category_filter_->findText(prev_cat);
    category_filter_->setCurrentIndex(idx >= 0 ? idx : 0);
    category_filter_->blockSignals(false);

    apply_filters(select_uuid);
}

void MainWindow::apply_filters(const std::string& select_uuid) {
    const QString query = search_edit_->text().trimmed();
    const bool filter_cat = (category_filter_->currentIndex() > 0);
    const QString wanted_cat = category_filter_->currentText();

    std::vector<EntryTableModel::Row> filtered;
    filtered.reserve(all_records_.size());
    for (const auto& r : all_records_) {
        const QString title = ui::to_qstring(r.title);
        const QString username = ui::to_qstring(r.username);
        const QString url = ui::to_qstring(r.url);
        const QString category = ui::to_qstring(r.category);
        if (filter_cat && category != wanted_cat) continue;
        if (!query.isEmpty()) {
            const bool match = title.contains(query, Qt::CaseInsensitive) ||
                               username.contains(query, Qt::CaseInsensitive) ||
                               url.contains(query, Qt::CaseInsensitive) ||
                               category.contains(query, Qt::CaseInsensitive);
            if (!match) continue;
        }
        filtered.push_back(EntryTableModel::Row{r.uuid, title, username, category});
    }

    table_model_->set_rows(std::move(filtered));

    if (table_model_->rowCount() == 0) {
        list_empty_label_->setText(
            all_records_.empty()
                ? tr("No entries yet.\nClick \"+ New Entry\" to add your first password.")
                : tr("No entries match your current search or category filter."));
        list_stack_->setCurrentIndex(0);
        show_entry_details(nullptr);
        return;
    }

    list_stack_->setCurrentIndex(1);
    int row = select_uuid.empty() ? 0 : table_model_->row_for_uuid(select_uuid);
    if (row < 0) row = 0;
    table_view_->selectRow(row);
    show_entry_details(find_record(table_model_->uuid_at(row)));
}

const VaultRecord* MainWindow::find_record(const std::string& uuid) const {
    for (const auto& r : all_records_) {
        if (r.uuid == uuid) return &r;
    }
    return nullptr;
}

const VaultRecord* MainWindow::selected_record() const {
    if (!table_view_->selectionModel()) return nullptr;
    const QModelIndex cur = table_view_->currentIndex();
    return cur.isValid() ? find_record(table_model_->uuid_at(cur.row())) : nullptr;
}

void MainWindow::show_entry_details(const VaultRecord* rec) {
    if (!rec) {
        detail_stack_->setCurrentIndex(0);
        return;
    }
    detail_stack_->setCurrentIndex(1);
    detail_title_->setText(ui::to_qstring(rec->title));
    detail_category_->setText(rec->category.empty() ? tr("General") : ui::to_qstring(rec->category));
    detail_user_->setText(rec->username.empty() ? QStringLiteral("—") : ui::to_qstring(rec->username));
    if (rec->password.empty()) {
        detail_pass_->setText(QStringLiteral("—"));
    } else if (detail_password_visible_) {
        detail_pass_->setText(ui::to_qstring(rec->password));
    } else {
        detail_pass_->setText(QStringLiteral("••••••••••••"));
    }

    const QString url = ui::to_qstring(rec->url);
    detail_url_->setText(url.isEmpty() ? QStringLiteral("—") : url);
    detail_copy_url_btn_->setEnabled(!url.isEmpty());

    const bool has_notes = !rec->notes.empty();
    detail_notes_group_->setVisible(has_notes);
    detail_notes_->setPlainText(has_notes ? ui::to_qstring(rec->notes) : QString());

    detail_meta_->setText(
        tr("Created %1  ·  Updated %2").arg(format_timestamp(rec->created_at), format_timestamp(rec->updated_at)));
}

void MainWindow::handle_add_entry() {
    EntryDialog dlg(this);
    if (dlg.exec() != QDialog::Accepted) return;
    VaultRecord rec = dlg.record();
    const VaultStatus st = storage_.add_entry(rec);
    if (st != VaultStatus::Ok) {
        QMessageBox::warning(this, tr("Save Failed"), QString::fromStdString(storage_.last_error()));
        return;
    }
    reload_entries(rec.uuid);
    status_msg_label_->setText(tr("Entry added."));
}

void MainWindow::handle_edit_selected() {
    const VaultRecord* cur = selected_record();
    if (!cur) return;
    EntryDialog dlg(this, cur);
    if (dlg.exec() != QDialog::Accepted) return;
    VaultRecord updated = dlg.record();
    const VaultStatus st = storage_.update_entry(updated);
    if (st != VaultStatus::Ok) {
        QMessageBox::warning(this, tr("Update Failed"), QString::fromStdString(storage_.last_error()));
        return;
    }
    reload_entries(updated.uuid);
    status_msg_label_->setText(tr("Entry updated."));
}

void MainWindow::handle_delete_selected() {
    const VaultRecord* cur = selected_record();
    if (!cur) return;
    const auto reply = QMessageBox::question(
        this, tr("Delete Entry"),
        tr("Permanently delete \"%1\"? This cannot be undone.").arg(ui::to_qstring(cur->title)),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (reply != QMessageBox::Yes) return;

    const VaultStatus st = storage_.delete_entry(cur->uuid);
    if (st != VaultStatus::Ok) {
        QMessageBox::warning(this, tr("Delete Failed"), QString::fromStdString(storage_.last_error()));
        return;
    }
    reload_entries();
    status_msg_label_->setText(tr("Entry deleted."));
}

void MainWindow::handle_copy_username() {
    const VaultRecord* cur = selected_record();
    if (!cur || cur->username.empty()) return;
    clipboard_.copy_secret(cur->username, kClipboardTimeout);
    status_msg_label_->setText(tr("Username copied to clipboard."));
}

void MainWindow::handle_copy_password() {
    const VaultRecord* cur = selected_record();
    if (!cur || cur->password.empty()) return;
    clipboard_.copy_secret(cur->password, kClipboardTimeout);
    status_msg_label_->setText(tr("Password copied to clipboard."));
}

void MainWindow::handle_copy_url() {
    const VaultRecord* cur = selected_record();
    if (!cur || cur->url.empty()) return;
    clipboard_.copy_secret(cur->url, kClipboardTimeout);
    status_msg_label_->setText(tr("URL copied to clipboard."));
}

void MainWindow::reset_inactivity_timer() {
    if (storage_.is_open()) inactivity_timer_.start();
}
