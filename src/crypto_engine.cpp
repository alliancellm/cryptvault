#include "crypto_engine.hpp"

#include <sodium.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <new>
#include <stdexcept>
#include <unordered_set>

// ---------------------------------------------------------------- SecretKey

SecretKey::SecretKey() {
    data_ = static_cast<uint8_t*>(sodium_malloc(kSize));
    if (!data_) throw std::bad_alloc();
    sodium_memzero(data_, kSize);
}

SecretKey::~SecretKey() {
    if (data_) sodium_free(data_);  // zeroes before freeing
}

SecretKey::SecretKey(SecretKey&& other) noexcept : data_(other.data_) {
    other.data_ = nullptr;
}

SecretKey& SecretKey::operator=(SecretKey&& other) noexcept {
    if (this != &other) {
        if (data_) sodium_free(data_);
        data_ = other.data_;
        other.data_ = nullptr;
    }
    return *this;
}

// ------------------------------------------------------------- CryptoEngine

static_assert(SealedData::kNonceSize == crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
static_assert(SecretKey::kSize == crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
static_assert(SecretKey::kSize == crypto_kdf_KEYBYTES);
static_assert(CryptoEngine::kSaltSize == crypto_pwhash_SALTBYTES);

bool CryptoEngine::initialize() {
    return sodium_init() >= 0;  // 0 = initialised, 1 = already initialised
}

SecretKey CryptoEngine::derive_master_key(const SecureString& password,
                                          std::span<const uint8_t, kSaltSize> salt,
                                          unsigned long long ops_limit,
                                          std::size_t mem_limit) {
    SecretKey key;
    if (crypto_pwhash(key.data(), SecretKey::kSize, password.data(), password.size(),
                      salt.data(), ops_limit, mem_limit, crypto_pwhash_ALG_ARGON2ID13) != 0) {
        throw std::runtime_error("Argon2id key derivation failed (not enough memory)");
    }
    return key;
}

SecretKey CryptoEngine::derive_subkey(const SecretKey& master, uint64_t subkey_id,
                                      std::string_view context) {
    if (!master.valid()) {
        throw std::invalid_argument("Master key is not initialized");
    }
    if (context.size() != crypto_kdf_CONTEXTBYTES) {
        throw std::invalid_argument("KDF context must be exactly 8 characters");
    }
    char ctx[crypto_kdf_CONTEXTBYTES];
    std::memcpy(ctx, context.data(), sizeof(ctx));

    SecretKey sub;
    if (crypto_kdf_derive_from_key(sub.data(), SecretKey::kSize, subkey_id, ctx, master.data()) != 0) {
        throw std::runtime_error("Sub-key derivation failed");
    }
    return sub;
}

SealedData CryptoEngine::seal(std::span<const uint8_t> plaintext, const SecretKey& key,
                              std::span<const uint8_t> aad) {
    if (!key.valid()) throw std::invalid_argument("Encryption key is not initialized");
    SealedData out;
    random_bytes(out.nonce);
    out.ciphertext.resize(plaintext.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);

    unsigned long long written = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            out.ciphertext.data(), &written, plaintext.data(), plaintext.size(),
            aad.empty() ? nullptr : aad.data(), aad.size(), nullptr, out.nonce.data(),
            key.data()) != 0) {
        throw std::runtime_error("Encryption failed");
    }
    out.ciphertext.resize(static_cast<std::size_t>(written));
    return out;
}

std::optional<SecureVector> CryptoEngine::open(std::span<const uint8_t> ciphertext,
                                               std::span<const uint8_t> nonce,
                                               const SecretKey& key,
                                               std::span<const uint8_t> aad) {
    if (!key.valid()) return std::nullopt;
    if (nonce.size() != SealedData::kNonceSize) return std::nullopt;
    if (ciphertext.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES) return std::nullopt;

    SecureVector plaintext(ciphertext.size() - crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long written = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            plaintext.empty() ? nullptr : plaintext.data(), &written, nullptr,
            ciphertext.data(), ciphertext.size(), aad.empty() ? nullptr : aad.data(),
            aad.size(), nonce.data(), key.data()) != 0) {
        return std::nullopt;
    }
    plaintext.resize(static_cast<std::size_t>(written));
    return plaintext;
}

void CryptoEngine::random_bytes(std::span<uint8_t> buffer) {
    if (!buffer.empty()) randombytes_buf(buffer.data(), buffer.size());
}

SecureString CryptoEngine::generate_password(std::size_t length, bool use_symbols) {
    static constexpr char kAlnum[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789";
    static constexpr char kSymbols[] = "!@#$%^&*()-_=+[]{};:,.<>?/~";

    length = std::clamp<std::size_t>(length, 4, 256);

    char pool[sizeof(kAlnum) + sizeof(kSymbols)];
    std::size_t pool_size = 0;
    for (std::size_t i = 0; i + 1 < sizeof(kAlnum); ++i) pool[pool_size++] = kAlnum[i];
    if (use_symbols) {
        for (std::size_t i = 0; i + 1 < sizeof(kSymbols); ++i) pool[pool_size++] = kSymbols[i];
    }

    SecureString password;
    password.reserve(length);
    for (std::size_t i = 0; i < length; ++i) {
        // randombytes_uniform() is unbiased (rejection sampling).
        password.push_back(pool[randombytes_uniform(static_cast<uint32_t>(pool_size))]);
    }
    return password;
}

std::string CryptoEngine::generate_uuid() {
    std::array<uint8_t, 16> b{};
    random_bytes(b);
    b[6] = static_cast<uint8_t>((static_cast<unsigned int>(b[6]) & 0x0Fu) | 0x40u);  // version 4
    b[8] = static_cast<uint8_t>((static_cast<unsigned int>(b[8]) & 0x3Fu) | 0x80u);  // RFC 4122 variant

    char out[37];
    static_cast<void>(std::snprintf(
        out, sizeof(out),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11],
        b[12], b[13], b[14], b[15]));
    return std::string(out, 36);
}

double CryptoEngine::estimate_entropy_bits(std::string_view password) {
    if (password.empty()) return 0.0;

    bool lower = false, upper = false, digit = false, symbol = false, non_ascii = false;
    std::unordered_set<unsigned char> distinct;
    std::size_t chars = 0;
    for (unsigned char c : password) {
        distinct.insert(c);
        if (c >= 0x80u) {
            non_ascii = true;
            if ((static_cast<unsigned int>(c) & 0xC0u) == 0x80u) continue;  // UTF-8 continuation byte
        } else if (c >= 'a' && c <= 'z') {
            lower = true;
        } else if (c >= 'A' && c <= 'Z') {
            upper = true;
        } else if (c >= '0' && c <= '9') {
            digit = true;
        } else {
            symbol = true;
        }
        ++chars;
    }

    double pool = 0;
    if (lower) pool += 26;
    if (upper) pool += 26;
    if (digit) pool += 10;
    if (symbol) pool += 33;
    if (non_ascii) pool += 64;
    if (pool < 2) pool = 2;

    // Penalise heavy repetition ("aaaaaaaa" is not 8 random characters).
    const double uniqueness = std::min(1.0, static_cast<double>(distinct.size()) /
                                                std::max<std::size_t>(1, chars) * 1.5);
    return static_cast<double>(chars) * std::log2(pool) * uniqueness;
}
