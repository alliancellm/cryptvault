#ifndef CRYPTVAULT_SECURE_ALLOCATOR_HPP
#define CRYPTVAULT_SECURE_ALLOCATOR_HPP

#include <sodium.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <string_view>
#include <vector>

// Allocator that wipes memory with sodium_memzero() before it is released.
//
// Earlier versions page-aligned and mlock()ed every allocation. That burned a
// full page per small string and silently failed once RLIMIT_MEMLOCK (often
// 8 MiB) was exhausted. Key material is now kept in a dedicated
// sodium_malloc() buffer (see SecretKey in crypto_engine.hpp); everything else
// relies on wipe-on-free plus process-level hardening (no core dumps, no
// ptrace attach) applied in main().
template <typename T>
struct SecureAllocator {
    using value_type = T;

    SecureAllocator() noexcept = default;
    template <typename U>
    SecureAllocator(const SecureAllocator<U>&) noexcept {}

    T* allocate(std::size_t n) {
        if (n == 0) return nullptr;
        if (n > std::numeric_limits<std::size_t>::max() / sizeof(T)) throw std::bad_alloc();
        void* ptr = std::malloc(n * sizeof(T));
        if (!ptr) throw std::bad_alloc();
        return static_cast<T*>(ptr);
    }

    void deallocate(T* p, std::size_t n) noexcept {
        if (!p) return;
        sodium_memzero(p, n * sizeof(T));
        std::free(p);
    }

    template <typename U>
    bool operator==(const SecureAllocator<U>&) const noexcept { return true; }
    template <typename U>
    bool operator!=(const SecureAllocator<U>&) const noexcept { return false; }
};

using SecureVector = std::vector<uint8_t, SecureAllocator<uint8_t>>;

// Minimal string type for secrets.
//
// std::basic_string with a custom allocator is NOT safe for secrets: short
// strings (<= 15 bytes in libstdc++) live inside the object itself thanks to
// the small-string optimisation and never reach the allocator, so they are not
// wiped. This type is backed by a vector, which has no SSO, so every byte goes
// through SecureAllocator and is zeroed on release or reallocation.
class SecureString {
public:
    SecureString() = default;
    SecureString(const char* data, std::size_t len) { assign(data, len); }
    explicit SecureString(std::string_view sv) { assign(sv.data(), sv.size()); }
    template <typename It>
    SecureString(It first, It last) {
        for (; first != last; ++first) push_back(static_cast<char>(*first));
    }

    SecureString(const SecureString& other) { assign(other.data(), other.size()); }
    SecureString& operator=(const SecureString& other) {
        if (this != &other) assign(other.data(), other.size());
        return *this;
    }
    SecureString(SecureString&& other) noexcept : buf_(std::move(other.buf_)) { other.clear(); }
    SecureString& operator=(SecureString&& other) noexcept {
        if (this != &other) {
            buf_ = std::move(other.buf_);
            other.clear();
        }
        return *this;
    }
    ~SecureString() = default;  // vector storage is wiped by SecureAllocator

    void assign(const char* data, std::size_t len) {
        if (len == 0 || data == nullptr) {
            clear();
            return;
        }
        if (!buf_.empty() && data >= buf_.data() && data < buf_.data() + buf_.size()) {
            // Self-assignment or overlapping slice: copy via temporary buffer.
            std::vector<char, SecureAllocator<char>> tmp;
            tmp.reserve(len + 1);
            tmp.insert(tmp.end(), data, data + len);
            tmp.push_back('\0');
            clear();
            buf_ = std::move(tmp);
            return;
        }
        clear();
        buf_.reserve(len + 1);
        buf_.insert(buf_.end(), data, data + len);
        buf_.push_back('\0');
    }

    void push_back(char c) {
        if (buf_.empty()) buf_.push_back('\0');
        // Reserve ahead manually so growth goes through the allocator (wiped).
        if (buf_.size() == buf_.capacity()) buf_.reserve(std::max<std::size_t>(16, buf_.capacity() * 2));
        buf_.back() = c;
        buf_.push_back('\0');
    }

    void append(std::string_view sv) {
        for (char c : sv) push_back(c);
    }

    void reserve(std::size_t n) { buf_.reserve(n + 1); }

    void clear() noexcept {
        if (!buf_.empty()) sodium_memzero(buf_.data(), buf_.size());
        buf_.clear();
    }

    [[nodiscard]] std::size_t size() const noexcept { return buf_.empty() ? 0 : buf_.size() - 1; }
    [[nodiscard]] bool empty() const noexcept { return size() == 0; }
    [[nodiscard]] const char* data() const noexcept { return buf_.empty() ? "" : buf_.data(); }
    [[nodiscard]] const char* c_str() const noexcept { return data(); }
    [[nodiscard]] std::string_view view() const noexcept { return {data(), size()}; }
    [[nodiscard]] const char* begin() const noexcept { return data(); }
    [[nodiscard]] const char* end() const noexcept { return data() + size(); }

    friend bool operator==(const SecureString& a, const SecureString& b) noexcept {
        return a.size() == b.size() &&
               (a.size() == 0 || sodium_memcmp(a.data(), b.data(), a.size()) == 0);
    }
    friend bool operator!=(const SecureString& a, const SecureString& b) noexcept { return !(a == b); }

private:
    std::vector<char, SecureAllocator<char>> buf_;
};

#endif
