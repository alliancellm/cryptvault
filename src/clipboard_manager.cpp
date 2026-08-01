#include "clipboard_manager.hpp"
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <condition_variable>

ClipboardManager::~ClipboardManager() {
    if (worker_thread.joinable()) {
        worker_thread.request_stop();
    }
}

void ClipboardManager::write_to_clipboard(const SecureString& text) {
    const char* wayland_display = std::getenv("WAYLAND_DISPLAY");
    FILE* pipe = nullptr;

    if (wayland_display != nullptr) {
        pipe = popen("wl-copy", "w");
    } else {
        pipe = popen("xclip -selection clipboard", "w");
    }

    if (pipe) {
        fwrite(text.data(), 1, text.size(), pipe);
        pclose(pipe);
    }
}

void ClipboardManager::clear_clipboard() {
    const char* wayland_display = std::getenv("WAYLAND_DISPLAY");
    if (wayland_display != nullptr) {
        std::system("wl-copy -c");
    } else {
        std::system("xclip -selection clipboard /dev/null");
    }
}

void ClipboardManager::copy_with_autoclear(const SecureString& data, std::chrono::seconds timeout) {
    if (worker_thread.joinable()) {
        worker_thread.request_stop();
        worker_thread.join();
    }

    worker_thread = std::jthread([data, timeout](std::stop_token stop_token) {
        write_to_clipboard(data);

        std::mutex mtx;
        std::unique_lock<std::mutex> lock(mtx);
        std::condition_variable_any cv;

        cv.wait_for(lock, stop_token, timeout, [] { return false; });

        clear_clipboard();
    });
}
