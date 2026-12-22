#ifndef CRYPTVAULT_STORAGE_MANAGER_HPP
#define CRYPTVAULT_STORAGE_MANAGER_HPP

#include "crypto_engine.hpp"
#include "secure_allocator.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

struct sqlite3;

struct VaultRecord {
    std::string uuid;  // assigned by add_entry() when empty
    SecureString title;
    SecureString username;
    SecureString password;
    SecureString url;
    SecureString notes;
    SecureString category;
    int64_t created_at = 0;  // Unix seconds, maintained by StorageManager
    int64_t updated_at = 0;
};

enum class VaultStatus {
    Ok,
    NotFound,           // vault file does not exist
    AlreadyExists,      // refusing to overwrite an existing vault
    WrongPassword,      // or the file is not a CryptVault database
    Corrupt,            // unreadable header / unsupported format
    CipherUnavailable,  // linked SQLite has no SQLCipher support
    NotOpen,
    InvalidArgument,
    IoError,
    Internal,
};

struct KdfParams {
    unsigned long long ops_limit;
    std::size_t mem_limit;
};

// Persistent, encrypted vault.
//
// File format (format_version 1):
//  * One SQLCipher 4 database file. Its first 16 bytes (the SQLCipher salt,
//    stored in clear) double as the Argon2id salt.
//  * master  = Argon2id(password, salt, ops, mem)
//  * db_key  = crypto_kdf(master, 1, "CVdbkey1")  -> SQLCipher raw key
//  * rec_key = crypto_kdf(master, 2, "CVrecky1")  -> per-entry encryption
//  * Every entry is a single XChaCha20-Poly1305 payload (title, username,
//    password, url, notes, category) with a random nonce, authenticated
//    together with the entry UUID so payloads cannot be swapped between rows.
class StorageManager {
public:
    // Argon2id cost used for real vaults: libsodium "MODERATE" profile
    // (3 passes, 256 MiB). Changing it breaks existing vaults.
    static constexpr KdfParams kDefaultKdf{3ULL, 256ULL * 1024 * 1024};
    static constexpr int kFormatVersion = 1;
    static constexpr std::size_t kMaxFieldBytes = 1024ULL * 1024ULL;

    explicit StorageManager(KdfParams kdf = kDefaultKdf);
    ~StorageManager();
    StorageManager(const StorageManager&) = delete;
    StorageManager& operator=(const StorageManager&) = delete;

    static bool vault_exists(const std::string& path);

    // Creates a brand-new vault. Never touches an existing file.
    VaultStatus create_vault(const std::string& path, const SecureString& master_password);

    // Opens an existing vault. A wrong password never modifies the file.
    VaultStatus open_vault(const std::string& path, const SecureString& master_password);

    [[nodiscard]] bool is_open() const noexcept { return db_ != nullptr; }
    void close() noexcept;

    // Loads every entry, newest first. Entries that fail authentication are
    // skipped and counted in `skipped` instead of aborting the whole load.
    VaultStatus load_entries(std::vector<VaultRecord>& out, std::size_t* skipped = nullptr);

    VaultStatus add_entry(VaultRecord& record);
    VaultStatus update_entry(VaultRecord& record);
    VaultStatus delete_entry(const std::string& uuid);

    [[nodiscard]] const std::string& last_error() const noexcept { return last_error_; }

    // Exposed for unit tests.
    static SecureVector pack_payload(const VaultRecord& record);
    static bool unpack_payload(const SecureVector& payload, VaultRecord& record);

private:
    VaultStatus fail(VaultStatus status, std::string message);
    VaultStatus open_with_keys(const std::string& path, const SecureString& password,
                               const std::array<uint8_t, CryptoEngine::kSaltSize>& salt,
                               bool create);
    bool exec(const char* sql);
    bool verify_cipher_available();

    KdfParams kdf_;
    sqlite3* db_ = nullptr;
    std::unique_ptr<SecretKey> record_key_;
    std::string last_error_;
};

const char* vault_status_message(VaultStatus status);

#endif
