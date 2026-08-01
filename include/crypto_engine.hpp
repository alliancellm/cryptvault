#ifndef CRYPTO_ENGINE_HPP
#define CRYPTO_ENGINE_HPP

#include "secure_allocator.hpp"
#include <span>
#include <array>
#include <cstdint>

struct CryptoResult {
    SecureVector ciphertext;
    std::array<uint8_t, 12> nonce;
    std::array<uint8_t, 16> tag;
};

class CryptoEngine {
public:
    static bool initialize();
    
    static std::array<uint8_t, 32> derive_key(
        const SecureString& master_password,
        std::span<const uint8_t, 16> salt
    );

    static CryptoResult encrypt(
        std::span<const uint8_t> plaintext,
        std::span<const uint8_t, 32> key
    );

    static SecureVector decrypt(
        std::span<const uint8_t> ciphertext,
        std::span<const uint8_t, 32> key,
        std::span<const uint8_t, 12> nonce,
        std::span<const uint8_t, 16> tag
    );

    static void generate_random_bytes(std::span<uint8_t> buffer);
    static SecureString generate_password(std::size_t length = 20);
};

#endif
