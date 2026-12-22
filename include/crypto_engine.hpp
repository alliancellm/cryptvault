#ifndef CRYPTVAULT_CRYPTO_ENGINE_HPP
#define CRYPTVAULT_CRYPTO_ENGINE_HPP

#include "secure_allocator.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// 256-bit key stored in a guarded, mlock()ed sodium_malloc() region.
// The memory is zeroed by sodium_free() when the key is destroyed.
class SecretKey {
public:
    static constexpr std::size_t kSize = 32;

    SecretKey();
    ~SecretKey();
    SecretKey(const SecretKey&) = delete;
    SecretKey& operator=(const SecretKey&) = delete;
    SecretKey(SecretKey&& other) noexcept;
    SecretKey& operator=(SecretKey&& other) noexcept;

    [[nodiscard]] bool valid() const noexcept { return data_ != nullptr; }
    [[nodiscard]] uint8_t* data() noexcept { return data_; }
    [[nodiscard]] const uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] std::span<const uint8_t, kSize> bytes() const noexcept {
        return std::span<const uint8_t, kSize>(data_, kSize);
    }

private:
    uint8_t* data_ = nullptr;
};

// Authenticated ciphertext produced by CryptoEngine::seal().
struct SealedData {
    static constexpr std::size_t kNonceSize = 24;  // XChaCha20-Poly1305
    std::array<uint8_t, kNonceSize> nonce{};
    std::vector<uint8_t> ciphertext;  // includes the 16-byte Poly1305 tag
};

class CryptoEngine {
public:
    static constexpr std::size_t kSaltSize = 16;

    // Must be called once before any other function. Returns false if
    // libsodium could not be initialised.
    static bool initialize();

    // Argon2id password hashing. Throws std::runtime_error if the KDF fails
    // (typically because the requested memory could not be allocated).
    static SecretKey derive_master_key(const SecureString& password,
                                       std::span<const uint8_t, kSaltSize> salt,
                                       unsigned long long ops_limit,
                                       std::size_t mem_limit);

    // Derives an independent sub-key (BLAKE2b based crypto_kdf) so the same
    // secret is never used for two purposes. `context` must be 8 characters.
    static SecretKey derive_subkey(const SecretKey& master, uint64_t subkey_id,
                                   std::string_view context);

    // XChaCha20-Poly1305 (IETF) encryption with a random 192-bit nonce.
    // `aad` is authenticated but not encrypted.
    static SealedData seal(std::span<const uint8_t> plaintext, const SecretKey& key,
                           std::span<const uint8_t> aad);

    // Returns std::nullopt if authentication fails (wrong key, tampered data,
    // wrong AAD or malformed input). Never throws on bad input.
    static std::optional<SecureVector> open(std::span<const uint8_t> ciphertext,
                                            std::span<const uint8_t> nonce,
                                            const SecretKey& key,
                                            std::span<const uint8_t> aad);

    static void random_bytes(std::span<uint8_t> buffer);

    // Uniformly random password. Uses letters and digits, plus symbols when
    // `use_symbols` is true. `length` is clamped to [4, 256].
    static SecureString generate_password(std::size_t length = 20, bool use_symbols = true);

    // Random RFC 4122 version 4 UUID in canonical lowercase form.
    static std::string generate_uuid();

    // Rough strength estimate in bits (character-pool size x length, with a
    // penalty for repeated characters). Only meant for UI feedback.
    static double estimate_entropy_bits(std::string_view password);
};

#endif
