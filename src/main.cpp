#include "crypto_engine.hpp"
#include "gui_window.hpp"
#include "ui_common.hpp"

#include <QApplication>
#include <QMessageBox>
#include <QStyleHints>

#ifdef __linux__
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#endif

#include <cstdio>

namespace {

// Best-effort process hardening on Linux: restrict file creation permissions
// (0600 files / 0700 dirs, including SQLCipher journals), disable core dumps,
// and block non-privileged ptrace attachment.
void harden_process() {
#ifdef __linux__
    ::umask(0077);
    ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    struct rlimit rl {};
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    ::setrlimit(RLIMIT_CORE, &rl);
#endif
}

}  // namespace

int main(int argc, char* argv[]) {
    harden_process();

    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("CryptVault"));
    app.setOrganizationName(QStringLiteral("CryptVault"));
#ifdef CRYPTVAULT_VERSION
    app.setApplicationVersion(QStringLiteral(CRYPTVAULT_VERSION));
#endif
    ui::apply_theme(app);

#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    QObject::connect(app.styleHints(), &QStyleHints::colorSchemeChanged, &app,
                     [&app](Qt::ColorScheme) { ui::apply_theme(app); });
#endif

    if (!CryptoEngine::initialize()) {
        static_cast<void>(std::fprintf(stderr, "Failed to initialize libsodium.\n"));
        QMessageBox::critical(nullptr, QObject::tr("Initialization Error"),
                              QObject::tr("Failed to initialize libsodium. CryptVault cannot start safely."));
        return 1;
    }

    MainWindow window;
    window.show();
    return app.exec();
}
