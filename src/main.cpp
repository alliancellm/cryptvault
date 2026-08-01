#include <QApplication>
#include "crypto_engine.hpp"
#include "gui_window.hpp"
#include <iostream>

int main(int argc, char *argv[]) {
    if (!CryptoEngine::initialize()) {
        std::cerr << "Libsodium başlatılamadı." << std::endl;
        return 1;
    }

    QApplication app(argc, argv);

    MainWindow window;
    window.show();

    return app.exec();
}
