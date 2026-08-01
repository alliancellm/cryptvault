#ifndef CLIPBOARD_MANAGER_HPP
#define CLIPBOARD_MANAGER_HPP

#include "secure_allocator.hpp"
#include <thread>
#include <chrono>

class ClipboardManager {
private:
    std::jthread worker_thread;

public:
    ~ClipboardManager();

    void copy_with_autoclear(
        const SecureString& data,
        std::chrono::seconds timeout = std::chrono::seconds(30)
    );

private:
    static void write_to_clipboard(const SecureString& text);
    static void clear_clipboard();
};

#endif
