#include "gui_window.hpp"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFormLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QSplitter>
#include <ctime>
#include <algorithm>

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    setWindowTitle("Offline Vault - Prodüksiyon Parola Yöneticisi");
    resize(960, 680);
    apply_modern_theme();
    setup_ui();
}

MainWindow::~MainWindow() = default;

void MainWindow::apply_modern_theme() {
    QString qss = R"(
        QMainWindow {
            background-color: #0f172a;
        }
        QWidget {
            color: #f8fafc;
            font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
            font-size: 13px;
        }
        QGroupBox {
            font-weight: bold;
            border: 1px solid #1e293b;
            border-radius: 12px;
            margin-top: 12px;
            padding-top: 16px;
            background-color: #1e293b;
        }
        QGroupBox::title {
            subcontrol-origin: margin;
            subcontrol-position: top left;
            padding: 2px 8px;
            color: #38bdf8;
        }
        QLineEdit, QTextEdit {
            background-color: #0f172a;
            border: 1px solid #334155;
            border-radius: 8px;
            padding: 8px 12px;
            color: #f8fafc;
            selection-background-color: #0284c7;
        }
        QLineEdit:focus, QTextEdit:focus {
            border: 1px solid #38bdf8;
            background-color: #0f172a;
        }
        QPushButton {
            background-color: #0284c7;
            color: #ffffff;
            border: none;
            border-radius: 8px;
            padding: 8px 16px;
            font-weight: 600;
        }
        QPushButton:hover {
            background-color: #0369a1;
        }
        QPushButton:pressed {
            background-color: #075985;
        }
        QTableWidget {
            background-color: #1e293b;
            border: 1px solid #334155;
            border-radius: 8px;
            gridline-color: #334155;
            alternate-background-color: #0f172a;
        }
        QTableWidget::item {
            padding: 6px;
            border-bottom: 1px solid #334155;
        }
        QTableWidget::item:selected {
            background-color: #334155;
            color: #38bdf8;
        }
        QHeaderView::section {
            background-color: #0f172a;
            color: #94a3b8;
            padding: 8px;
            border: none;
            border-bottom: 2px solid #334155;
            font-weight: bold;
        }
        QSplitter::handle {
            background-color: #334155;
            height: 2px;
        }
        QLabel {
            color: #cbd5e1;
        }
    )";
    this->setStyleSheet(qss);
}

void MainWindow::setup_ui() {
    stacked_widget_ = new QStackedWidget(this);
    stacked_widget_->addWidget(create_login_widget());
    stacked_widget_->addWidget(create_vault_widget());
    setCentralWidget(stacked_widget_);
}

void MainWindow::switch_page_animated(int index) {
    if (!stacked_widget_ || index < 0 || index >= stacked_widget_->count()) return;
    if (stacked_widget_->currentIndex() == index) return;

    QWidget* next = stacked_widget_->widget(index);

    auto* opacity_effect = new QGraphicsOpacityEffect(next);
    next->setGraphicsEffect(opacity_effect);

    auto* anim = new QPropertyAnimation(opacity_effect, "opacity");
    anim->setDuration(250);
    anim->setStartValue(0.0);
    anim->setEndValue(1.0);
    anim->setEasingCurve(QEasingCurve::InOutQuad);

    stacked_widget_->setCurrentIndex(index);
    anim->start(QAbstractAnimation::DeleteWhenStopped);
}

void MainWindow::shake_widget(QWidget* widget) {
    if (!widget) return;
    QPoint orig_pos = widget->pos();
    auto* anim = new QPropertyAnimation(widget, "pos", widget);
    anim->setDuration(300);
    anim->setEasingCurve(QEasingCurve::InOutQuad);
    anim->setKeyValueAt(0.0, orig_pos);
    anim->setKeyValueAt(0.2, orig_pos + QPoint(-8, 0));
    anim->setKeyValueAt(0.4, orig_pos + QPoint(8, 0));
    anim->setKeyValueAt(0.6, orig_pos + QPoint(-5, 0));
    anim->setKeyValueAt(0.8, orig_pos + QPoint(5, 0));
    anim->setKeyValueAt(1.0, orig_pos);
    anim->start(QAbstractAnimation::DeleteWhenStopped);
}

QWidget* MainWindow::create_login_widget() {
    QWidget* widget = new QWidget(this);
    QVBoxLayout* layout = new QVBoxLayout(widget);
    layout->setAlignment(Qt::AlignCenter);

    QGroupBox* group = new QGroupBox("Güvenli Kasa Girişi", widget);
    group->setFixedSize(380, 220);
    QVBoxLayout* group_layout = new QVBoxLayout(group);
    group_layout->setSpacing(12);
    group_layout->setContentsMargins(20, 24, 20, 20);

    master_pass_input_ = new QLineEdit(group);
    master_pass_input_->setEchoMode(QLineEdit::Password);
    master_pass_input_->setPlaceholderText("Ana Parola");

    QPushButton* login_btn = new QPushButton("Kasayı Aç / Oluştur", group);
    login_status_label_ = new QLabel("", group);
    login_status_label_->setAlignment(Qt::AlignCenter);

    group_layout->addWidget(master_pass_input_);
    group_layout->addWidget(login_btn);
    group_layout->addWidget(login_status_label_);

    layout->addWidget(group);

    connect(login_btn, &QPushButton::clicked, this, &MainWindow::handle_login);
    connect(master_pass_input_, &QLineEdit::returnPressed, this, &MainWindow::handle_login);

    return widget;
}

QWidget* MainWindow::create_vault_widget() {
    QWidget* widget = new QWidget(this);
    QVBoxLayout* main_layout = new QVBoxLayout(widget);
    main_layout->setContentsMargins(16, 16, 16, 16);

    QSplitter* splitter = new QSplitter(Qt::Vertical, widget);

    QWidget* top_widget = new QWidget(splitter);
    QVBoxLayout* top_layout = new QVBoxLayout(top_widget);
    top_layout->setContentsMargins(0, 0, 0, 0);

    QHBoxLayout* search_layout = new QHBoxLayout();
    search_input_ = new QLineEdit(top_widget);
    search_input_->setPlaceholderText("Kayıtlarda Ara (Başlık, Kullanıcı Adı, URL)...");
    search_layout->addWidget(search_input_);
    top_layout->addLayout(search_layout);

    records_table_ = new QTableWidget(top_widget);
    records_table_->setColumnCount(5);
    records_table_->setHorizontalHeaderLabels({"Başlık", "Kullanıcı Adı", "URL", "Kategori", "İşlemler"});
    records_table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    records_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    records_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    records_table_->setAlternatingRowColors(true);
    top_layout->addWidget(records_table_);

    QWidget* bottom_widget = new QWidget(splitter);
    QVBoxLayout* bottom_layout = new QVBoxLayout(bottom_widget);
    bottom_layout->setContentsMargins(0, 0, 0, 0);

    QGroupBox* form_group = new QGroupBox("Yeni Kayıt Ekle", bottom_widget);
    QFormLayout* form_layout = new QFormLayout(form_group);
    form_layout->setContentsMargins(16, 20, 16, 16);
    form_layout->setSpacing(10);

    title_input_ = new QLineEdit(form_group);
    user_input_ = new QLineEdit(form_group);

    QHBoxLayout* pass_layout = new QHBoxLayout();
    pass_input_ = new QLineEdit(form_group);
    QPushButton* gen_btn = new QPushButton("Rastgele Üret (24)", form_group);
    pass_layout->addWidget(pass_input_);
    pass_layout->addWidget(gen_btn);

    url_input_ = new QLineEdit(form_group);
    notes_input_ = new QTextEdit(form_group);
    notes_input_->setMaximumHeight(60);

    form_layout->addRow("Başlık:", title_input_);
    form_layout->addRow("Kullanıcı Adı:", user_input_);
    form_layout->addRow("Parola:", pass_layout);
    form_layout->addRow("URL:", url_input_);
    form_layout->addRow("Notlar:", notes_input_);

    QPushButton* add_btn = new QPushButton("Veritabanına Kaydet", form_group);
    form_layout->addRow(add_btn);

    bottom_layout->addWidget(form_group);

    vault_status_label_ = new QLabel("", bottom_widget);
    bottom_layout->addWidget(vault_status_label_);

    splitter->addWidget(top_widget);
    splitter->addWidget(bottom_widget);
    splitter->setSizes({360, 260});

    main_layout->addWidget(splitter);

    connect(search_input_, &QLineEdit::textChanged, this, &MainWindow::handle_search);
    connect(gen_btn, &QPushButton::clicked, this, &MainWindow::handle_generate_password);
    connect(add_btn, &QPushButton::clicked, this, &MainWindow::handle_add_entry);

    return widget;
}

void MainWindow::handle_login() {
    std::string pass_str = master_pass_input_->text().toStdString();
    if (pass_str.empty()) {
        login_status_label_->setText("Parola alanı boş olamaz.");
        shake_widget(master_pass_input_);
        return;
    }

    current_master_password_ = SecureString(pass_str.begin(), pass_str.end());
    std::string db_path = "vault.db";

    bool success = false;
    if (storage_.open_vault(db_path, current_master_password_)) {
        success = true;
    } else {
        if (storage_.create_new_vault(db_path, current_master_password_)) {
            success = true;
        }
    }

    if (success) {
        switch_page_animated(1);
        refresh_vault_table();
    } else {
        login_status_label_->setText("Giriş Başarısız: Yanlış parola veya bozuk veritabanı.");
        shake_widget(master_pass_input_);
    }
}

void MainWindow::refresh_vault_table() {
    if (!storage_.get_all_entries(cached_records_)) {
        vault_status_label_->setText("Kayıtlar yüklenirken hata oluştu.");
        return;
    }
    handle_search(search_input_->text());
}

void MainWindow::handle_search(const QString& filter_text) {
    records_table_->setRowCount(0);
    std::string term = filter_text.toLower().toStdString();

    for (const auto& rec : cached_records_) {
        std::string t = rec.title.c_str();
        std::string u = rec.username.c_str();
        std::string url = rec.url;

        std::string t_low = t;
        std::string u_low = u;
        std::string url_low = url;
        std::transform(t_low.begin(), t_low.end(), t_low.begin(), ::tolower);
        std::transform(u_low.begin(), u_low.end(), u_low.begin(), ::tolower);
        std::transform(url_low.begin(), url_low.end(), url_low.begin(), ::tolower);

        if (!term.empty() && t_low.find(term) == std::string::npos && 
            u_low.find(term) == std::string::npos && 
            url_low.find(term) == std::string::npos) {
            continue;
        }

        int row = records_table_->rowCount();
        records_table_->insertRow(row);

        records_table_->setItem(row, 0, new QTableWidgetItem(QString::fromUtf8(t.c_str())));
        records_table_->setItem(row, 1, new QTableWidgetItem(QString::fromUtf8(u.c_str())));
        records_table_->setItem(row, 2, new QTableWidgetItem(QString::fromUtf8(url.c_str())));
        records_table_->setItem(row, 3, new QTableWidgetItem(QString::fromUtf8(rec.category.c_str())));

        QWidget* action_widget = new QWidget();
        QHBoxLayout* layout = new QHBoxLayout(action_widget);
        layout->setContentsMargins(4, 2, 4, 2);
        layout->setSpacing(4);

        QPushButton* btn_user = new QPushButton("👤 Kullanıcı", action_widget);
        QPushButton* btn_pass = new QPushButton("🔑 Parola", action_widget);
        QPushButton* btn_del = new QPushButton("🗑️ Sil", action_widget);

        btn_del->setStyleSheet("QPushButton { background-color: #991b1b; } QPushButton:hover { background-color: #7f1d1d; }");

        layout->addWidget(btn_user);
        layout->addWidget(btn_pass);
        layout->addWidget(btn_del);

        records_table_->setCellWidget(row, 4, action_widget);

        SecureString pass_copy = rec.password;
        SecureString user_copy = rec.username;
        std::string uuid = rec.uuid;

        connect(btn_user, &QPushButton::clicked, this, [this, user_copy]() {
            clipboard_.copy_with_autoclear(user_copy, std::chrono::seconds(30));
            vault_status_label_->setText("Kullanıcı adı panoya kopyalandı.");
        });

        connect(btn_pass, &QPushButton::clicked, this, [this, pass_copy]() {
            clipboard_.copy_with_autoclear(pass_copy, std::chrono::seconds(30));
            vault_status_label_->setText("Parola panoya kopyalandı (30s temizleme süresi).");
        });

        connect(btn_del, &QPushButton::clicked, this, [this, uuid]() {
            if (storage_.delete_entry(uuid)) {
                vault_status_label_->setText("Kayıt başarıyla silindi.");
                refresh_vault_table();
            } else {
                vault_status_label_->setText("Silme hatası.");
            }
        });
    }
}

void MainWindow::handle_generate_password() {
    SecureString pw = CryptoEngine::generate_password(24);
    pass_input_->setText(QString::fromUtf8(pw.c_str()));
    vault_status_label_->setText("24 karakterli güçlü parola üretildi.");
}

void MainWindow::handle_add_entry() {
    VaultRecord record;
    record.uuid = "rec-" + std::to_string(std::time(nullptr));

    std::string t = title_input_->text().toStdString();
    std::string u = user_input_->text().toStdString();
    std::string p = pass_input_->text().toStdString();
    std::string n = notes_input_->toPlainText().toStdString();

    if (t.empty()) {
        vault_status_label_->setText("Başlık alanı boş bırakılamaz.");
        shake_widget(title_input_);
        return;
    }

    record.title = SecureString(t.begin(), t.end());
    record.username = SecureString(u.begin(), u.end());
    record.password = SecureString(p.begin(), p.end());
    record.url = url_input_->text().toStdString();
    record.notes = SecureString(n.begin(), n.end());
    record.category = "Genel";

    if (storage_.add_entry(record)) {
        vault_status_label_->setText("Kayıt veritabanına şifrelenerek eklendi.");
        title_input_->clear();
        user_input_->clear();
        pass_input_->clear();
        url_input_->clear();
        notes_input_->clear();
        refresh_vault_table();
    } else {
        vault_status_label_->setText("Kayıt ekleme hatası.");
        shake_widget(title_input_);
    }
}

#include "gui_window.moc"