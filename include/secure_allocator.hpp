#ifndef SECURE_ALLOCATOR_HPP
#define SECURE_ALLOCATOR_HPP

#include <cstdlib>
#include <cstddef>
#include <new>
#include <string>
#include <vector>
#include <unistd.h>
#include <sys/mman.h>
#include <sodium.h>

template <typename T>
struct SecureAllocator {
    using value_type = T;

    SecureAllocator() noexcept = default;
    template <typename U>
    SecureAllocator(const SecureAllocator<U>&) noexcept {}

    T* allocate(std::size_t n) {
        if (n == 0) return nullptr;
        std::size_t bytes = n * sizeof(T);
        void* ptr = nullptr;
        
        long page_size = sysconf(_SC_PAGESIZE);
        if (page_size <= 0) page_size = 4096;

        if (posix_memalign(&ptr, static_cast<std::size_t>(page_size), bytes) != 0) {
            throw std::bad_alloc();
        }

        #ifdef __linux__
        ::mlock(ptr, bytes);
        #endif

        return static_cast<T*>(ptr);
    }

    void deallocate(T* p, std::size_t n) noexcept {
        if (p) {
            std::size_t bytes = n * sizeof(T);
            ::sodium_memzero(p, bytes);
            
            #ifdef __linux__
            ::munlock(p, bytes);
            #endif
            
            std::free(p);
        }
    }

    template <typename U>
    bool operator==(const SecureAllocator<U>&) const noexcept { return true; }
    template <typename U>
    bool operator!=(const SecureAllocator<U>&) const noexcept { return false; }
};

using SecureString = std::basic_string<char, std::char_traits<char>, SecureAllocator<char>>;
using SecureVector = std::vector<uint8_t, SecureAllocator<uint8_t>>;

#endif
