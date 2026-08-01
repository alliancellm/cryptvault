#include "crypto_engine.hpp"
#include <openssl/evp.h>
#include <sodium.h>
#include <stdexcept>
#include <array>

bool CryptoEngine::initialize() {
    return sodium_init() != -1;
}

std::array<uint8_t, 32> CryptoEngine::derive_key(
    const SecureString& master_password,
    std::span<const uint8_t, 16> salt
) {
    std::array<uint8_t, 32> derived_key;
    
    if (crypto_pwhash(
            derived_key.data(),
            derived_key.size(),
            master_password.c_str(),
            master_password.size(),
            salt.data(),
            3,                     // opslimit
            67108864,              // memlimit (64 MiB)
            crypto_pwhash_ALG_ARGON2ID13
        ) != 0) {
        throw std::runtime_error("Argon2id key derivation failed (Out of memory)");
    }

    return derived_key;
}

CryptoResult CryptoEngine::encrypt(
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t, 32> key
) {
    CryptoResult result;
    generate_random_bytes(result.nonce);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX allocation failed");

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, result.nonce.size(), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), result.nonce.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("AES-256-GCM initialization failed");
    }

    result.ciphertext.resize(plaintext.size());
    int len = 0;

    if (EVP_EncryptUpdate(ctx, result.ciphertext.data(), &len, plaintext.data(), plaintext.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("AES-256-GCM encryption update failed");
    }

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, result.ciphertext.data() + len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("AES-256-GCM encryption final failed");
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, result.tag.size(), result.tag.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to retrieve authentication tag");
    }

    EVP_CIPHER_CTX_free(ctx);
    return result;
}

SecureVector CryptoEngine::decrypt(
    std::span<const uint8_t> ciphertext,
    std::span<const uint8_t, 32> key,
    std::span<const uint8_t, 12> nonce,
    std::span<const uint8_t, 16> tag
) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX allocation failed");

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, nonce.size(), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("AES-256-GCM decryption init failed");
    }

    SecureVector plaintext(ciphertext.size());
    int len = 0;

    if (EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), ciphertext.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("AES-256-GCM decryption update failed");
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, tag.size(), const_cast<uint8_t*>(tag.data())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to set authentication tag");
    }

    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &final_len) <= 0) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Decryption failed: Integrity tag mismatch or corrupt data");
    }

    EVP_CIPHER_CTX_free(ctx);
    return plaintext;
}

void CryptoEngine::generate_random_bytes(std::span<uint8_t> buffer) {
    randombytes_buf(buffer.data(), buffer.size());
}

SecureString CryptoEngine::generate_password(std::size_t length) {
    static const char charset[] =
        "0123456789"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "!@#$%^&*()_+-=[]{}|;:,.<>?";

    SecureString password;
    password.reserve(length);

    for (std::size_t i = 0; i < length; ++i) {
        uint32_t idx = randombytes_uniform(sizeof(charset) - 1);
        password.push_back(charset[idx]);
    }

    return password;
}
