#include "storage_manager.hpp"

#include <sqlite3.h>
#include <sodium.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <climits>
#include <cstring>
#include <ctime>
#include <exception>
#include <fstream>
#include <new>
#include <utility>

namespace {

constexpr char kAadPrefix[] = "cryptvault/v1/";
constexpr uint8_t kPayloadVersion = 1;
constexpr char kDbKeyContext[] = "CVdbkey1";
constexpr char kRecordKeyContext[] = "CVrecky1";
constexpr std::array<char, 16> kPlainSqliteHeader = {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f',
                                                     'o', 'r', 'm', 'a', 't', ' ', '3', '\0'};

struct Statement {
    sqlite3_stmt* stmt = nullptr;
    Statement() = default;
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    ~Statement() {
        if (stmt) sqlite3_finalize(stmt);
    }
};

std::vector<uint8_t> make_aad(const std::string& uuid) {
    std::vector<uint8_t> aad(kAadPrefix, kAadPrefix + sizeof(kAadPrefix) - 1);
    aad.insert(aad.end(), uuid.begin(), uuid.end());
    return aad;
}

int64_t now_seconds() {
    return static_cast<int64_t>(std::time(nullptr));
}

bool fields_within_limits(const VaultRecord& r) {
    for (const SecureString* f : {&r.title, &r.username, &r.password, &r.url, &r.notes, &r.category}) {
        if (f->size() > StorageManager::kMaxFieldBytes) return false;
    }
    return true;
}

bool is_valid_uuid(const std::string& uuid) {
    if (uuid.size() != 36) return false;
    for (std::size_t i = 0; i < uuid.size(); ++i) {
        const char c = uuid[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

}  // namespace

const char* vault_status_message(VaultStatus status) {
    switch (status) {
        case VaultStatus::Ok: return "OK";
        case VaultStatus::NotFound: return "The vault file does not exist.";
        case VaultStatus::AlreadyExists: return "A vault already exists at this location.";
        case VaultStatus::WrongPassword: return "Wrong master password, or the file is not a CryptVault vault.";
        case VaultStatus::Corrupt: return "The vault file is damaged or uses an unsupported format.";
        case VaultStatus::CipherUnavailable: return "SQLCipher support is missing; refusing to store data unencrypted.";
        case VaultStatus::NotOpen: return "The vault is locked.";
        case VaultStatus::InvalidArgument: return "Invalid input.";
        case VaultStatus::IoError: return "The vault file could not be read or written.";
        case VaultStatus::Internal: return "Unexpected internal error.";
    }
    return "Unknown error.";
}

StorageManager::StorageManager(KdfParams kdf) : kdf_(kdf) {}

StorageManager::~StorageManager() {
    close();
}

void StorageManager::close() noexcept {
    if (db_) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
    record_key_.reset();  // sodium_free() wipes the key
}

VaultStatus StorageManager::fail(VaultStatus status, std::string message) {
    last_error_ = message.empty() ? vault_status_message(status) : std::move(message);
    return status;
}

bool StorageManager::exec(const char* sql) {
    char* err = nullptr;
    const int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        last_error_ = err ? err : sqlite3_errstr(rc);
        sqlite3_free(err);
        return false;
    }
    return true;
}

bool StorageManager::verify_cipher_available() {
    Statement st;
    if (sqlite3_prepare_v2(db_, "PRAGMA cipher_version;", -1, &st.stmt, nullptr) != SQLITE_OK) return false;
    if (sqlite3_step(st.stmt) != SQLITE_ROW) return false;
    const unsigned char* v = sqlite3_column_text(st.stmt, 0);
    return v != nullptr && v[0] != '\0';
}

bool StorageManager::vault_exists(const std::string& path) {
    struct stat st {};
    return ::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

VaultStatus StorageManager::open_with_keys(const std::string& path, const SecureString& password,
                                           const std::array<uint8_t, CryptoEngine::kSaltSize>& salt,
                                           bool create) {
    SecretKey db_key;
    SecretKey record_key;
    try {
        const SecretKey master = CryptoEngine::derive_master_key(password, salt, kdf_.ops_limit, kdf_.mem_limit);
        db_key = CryptoEngine::derive_subkey(master, 1, kDbKeyContext);
        record_key = CryptoEngine::derive_subkey(master, 2, kRecordKeyContext);
    } catch (const std::exception& e) {
        return fail(VaultStatus::Internal, e.what());
    }

    // The file always exists at this point (create_vault pre-creates it with
    // O_EXCL and 0600), so SQLITE_OPEN_CREATE is deliberately not passed.
    if (sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
        std::string msg = db_ ? sqlite3_errmsg(db_) : "sqlite3_open_v2 failed";
        close();
        return fail(VaultStatus::IoError, msg);
    }

    sqlite3_busy_timeout(db_, 3000);

    if (!verify_cipher_available()) {
        close();
        return fail(VaultStatus::CipherUnavailable, {});
    }

    // Keep SQLCipher from logging decryption failures (wrong password) to
    // stderr. Best effort: older releases may not know this pragma.
    exec("PRAGMA cipher_log_level = NONE;");

    // Raw key with explicit salt: "x'<64 hex key><32 hex salt>'".
    {
        SecureString key_spec;
        key_spec.reserve(2 + 64 + 32 + 1);
        char hex[2 * SecretKey::kSize + 1];
        key_spec.append("x'");
        sodium_bin2hex(hex, sizeof(hex), db_key.data(), SecretKey::kSize);
        key_spec.append(std::string_view(hex, 2 * SecretKey::kSize));
        sodium_bin2hex(hex, sizeof(hex), salt.data(), salt.size());
        key_spec.append(std::string_view(hex, 2 * salt.size()));
        key_spec.append("'");
        sodium_memzero(hex, sizeof(hex));

        if (sqlite3_key_v2(db_, "main", key_spec.data(), static_cast<int>(key_spec.size())) != SQLITE_OK) {
            close();
            return fail(VaultStatus::Internal, "Failed to apply the database key");
        }
    }

    exec("PRAGMA cipher_memory_security = ON;");  // best effort

    if (!exec("SELECT count(*) FROM sqlite_master;")) {
        close();
        return create ? fail(VaultStatus::Internal, last_error_) : fail(VaultStatus::WrongPassword, {});
    }

    if (!exec("PRAGMA secure_delete = ON;") || !exec("PRAGMA temp_store = MEMORY;") ||
        !exec("PRAGMA synchronous = FULL;")) {
        close();
        return fail(VaultStatus::Internal, last_error_);
    }

    if (create) {
        const char* schema =
            "BEGIN;"
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            "INSERT INTO meta (key, value) VALUES ('format_version', '1'), ('app', 'CryptVault');"
            "CREATE TABLE entries ("
            "  uuid TEXT PRIMARY KEY,"
            "  nonce BLOB NOT NULL,"
            "  payload BLOB NOT NULL,"
            "  created_at INTEGER NOT NULL,"
            "  updated_at INTEGER NOT NULL);"
            "PRAGMA user_version = 1;"
            "COMMIT;";
        if (!exec(schema)) {
            std::string msg = last_error_;
            close();
            return fail(VaultStatus::Internal, msg);
        }
    } else {
        Statement st;
        int version = -1;
        if (sqlite3_prepare_v2(db_, "PRAGMA user_version;", -1, &st.stmt, nullptr) == SQLITE_OK &&
            sqlite3_step(st.stmt) == SQLITE_ROW) {
            version = sqlite3_column_int(st.stmt, 0);
        }
        if (version != kFormatVersion) {
            close();
            return fail(VaultStatus::Corrupt, "Unsupported vault format version " + std::to_string(version));
        }
    }

    try {
        record_key_ = std::make_unique<SecretKey>(std::move(record_key));
    } catch (const std::bad_alloc&) {
        close();
        return fail(VaultStatus::Internal, "Out of memory");
    }
    last_error_.clear();
    return VaultStatus::Ok;
}

VaultStatus StorageManager::create_vault(const std::string& path, const SecureString& master_password) {
    close();
    if (path.empty() || master_password.empty()) return fail(VaultStatus::InvalidArgument, {});

    // O_EXCL guarantees we never overwrite an existing vault, O_NOFOLLOW
    // refuses to follow a planted symlink, 0600 keeps the file private.
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (errno == EEXIST) return fail(VaultStatus::AlreadyExists, {});
        return fail(VaultStatus::IoError, std::string("Cannot create vault file: ") + std::strerror(errno));
    }
    ::close(fd);

    auto discard = [&path]() {
        ::unlink(path.c_str());
        ::unlink((path + "-journal").c_str());
    };

    std::array<uint8_t, CryptoEngine::kSaltSize> salt{};
    CryptoEngine::random_bytes(salt);

    const VaultStatus st = open_with_keys(path, master_password, salt, true);
    if (st != VaultStatus::Ok) {
        discard();
        return st;
    }

    // Self-check: the Argon2id salt must be what SQLCipher wrote into the
    // file header, otherwise the vault could never be reopened.
    std::array<uint8_t, CryptoEngine::kSaltSize> header{};
    std::ifstream in(path, std::ios::binary);
    in.read(reinterpret_cast<char*>(header.data()), static_cast<std::streamsize>(header.size()));
    if (in.gcount() != static_cast<std::streamsize>(header.size()) ||
        sodium_memcmp(header.data(), salt.data(), salt.size()) != 0) {
        close();
        discard();
        return fail(VaultStatus::Internal, "SQLCipher did not store the expected salt in the file header");
    }
    return VaultStatus::Ok;
}

VaultStatus StorageManager::open_vault(const std::string& path, const SecureString& master_password) {
    close();
    if (path.empty() || master_password.empty()) return fail(VaultStatus::InvalidArgument, {});
    if (!vault_exists(path)) return fail(VaultStatus::NotFound, {});

    std::array<uint8_t, CryptoEngine::kSaltSize> salt{};
    {
        std::ifstream in(path, std::ios::binary);
        if (!in) return fail(VaultStatus::IoError, "Cannot read the vault file");
        in.read(reinterpret_cast<char*>(salt.data()), static_cast<std::streamsize>(salt.size()));
        if (in.gcount() != static_cast<std::streamsize>(salt.size())) {
            return fail(VaultStatus::Corrupt, "The vault file is too short");
        }
    }
    if (std::memcmp(salt.data(), kPlainSqliteHeader.data(), salt.size()) == 0) {
        return fail(VaultStatus::Corrupt, "This is an unencrypted SQLite file, not a CryptVault vault");
    }
    return open_with_keys(path, master_password, salt, false);
}

SecureVector StorageManager::pack_payload(const VaultRecord& r) {
    SecureVector out;
    std::size_t total = 1;
    for (const SecureString* f : {&r.title, &r.username, &r.password, &r.url, &r.notes, &r.category}) {
        total += 4 + f->size();
    }
    out.reserve(total);
    out.push_back(kPayloadVersion);
    for (const SecureString* f : {&r.title, &r.username, &r.password, &r.url, &r.notes, &r.category}) {
        const auto len = static_cast<uint32_t>(f->size());
        // Explicit little-endian so the format does not depend on the host.
        out.push_back(static_cast<uint8_t>(len & 0xFFu));
        out.push_back(static_cast<uint8_t>((len >> 8u) & 0xFFu));
        out.push_back(static_cast<uint8_t>((len >> 16u) & 0xFFu));
        out.push_back(static_cast<uint8_t>((len >> 24u) & 0xFFu));
        out.insert(out.end(), f->begin(), f->end());
    }
    return out;
}

bool StorageManager::unpack_payload(const SecureVector& in, VaultRecord& r) {
    if (in.empty() || in[0] != kPayloadVersion) return false;
    std::size_t offset = 1;
    for (SecureString* f : {&r.title, &r.username, &r.password, &r.url, &r.notes, &r.category}) {
        if (in.size() - offset < 4) return false;
        const uint32_t len = static_cast<uint32_t>(in[offset]) |
                             (static_cast<uint32_t>(in[offset + 1]) << 8u) |
                             (static_cast<uint32_t>(in[offset + 2]) << 16u) |
                             (static_cast<uint32_t>(in[offset + 3]) << 24u);
        offset += 4;
        if (len > kMaxFieldBytes || len > in.size() - offset) return false;
        f->assign(reinterpret_cast<const char*>(in.data() + offset), len);
        offset += len;
    }
    return offset == in.size();
}

VaultStatus StorageManager::load_entries(std::vector<VaultRecord>& out, std::size_t* skipped) {
    out.clear();
    if (skipped) *skipped = 0;
    if (!db_ || !record_key_) return fail(VaultStatus::NotOpen, {});

    try {
        Statement st;
        const char* sql =
            "SELECT uuid, nonce, payload, created_at, updated_at FROM entries "
            "ORDER BY updated_at DESC, uuid;";
        if (sqlite3_prepare_v2(db_, sql, -1, &st.stmt, nullptr) != SQLITE_OK) {
            return fail(VaultStatus::Internal, sqlite3_errmsg(db_));
        }

        int rc;
        while ((rc = sqlite3_step(st.stmt)) == SQLITE_ROW) {
            const unsigned char* uuid_text = sqlite3_column_text(st.stmt, 0);
            const auto* nonce = static_cast<const uint8_t*>(sqlite3_column_blob(st.stmt, 1));
            const int nonce_len = sqlite3_column_bytes(st.stmt, 1);
            const auto* payload = static_cast<const uint8_t*>(sqlite3_column_blob(st.stmt, 2));
            const int payload_len = sqlite3_column_bytes(st.stmt, 2);

            VaultRecord rec;
            rec.uuid = uuid_text ? reinterpret_cast<const char*>(uuid_text) : "";
            rec.created_at = sqlite3_column_int64(st.stmt, 3);
            rec.updated_at = sqlite3_column_int64(st.stmt, 4);

            bool ok = false;
            if (nonce && payload && nonce_len > 0 && payload_len > 0) {
                const auto aad = make_aad(rec.uuid);
                auto plain = CryptoEngine::open(
                    std::span<const uint8_t>(payload, static_cast<std::size_t>(payload_len)),
                    std::span<const uint8_t>(nonce, static_cast<std::size_t>(nonce_len)),
                    *record_key_, aad);
                ok = plain && unpack_payload(*plain, rec);
            }
            if (ok) {
                out.push_back(std::move(rec));
            } else if (skipped) {
                ++*skipped;
            }
        }
        if (rc != SQLITE_DONE) return fail(VaultStatus::IoError, sqlite3_errmsg(db_));
    } catch (const std::exception& e) {
        out.clear();
        return fail(VaultStatus::Internal, e.what());
    }
    return VaultStatus::Ok;
}

VaultStatus StorageManager::add_entry(VaultRecord& record) {
    if (!db_ || !record_key_) return fail(VaultStatus::NotOpen, {});
    if (record.title.empty() || !fields_within_limits(record)) return fail(VaultStatus::InvalidArgument, {});

    try {
        VaultRecord staged = record;
        if (staged.uuid.empty()) staged.uuid = CryptoEngine::generate_uuid();
        if (!is_valid_uuid(staged.uuid)) return fail(VaultStatus::InvalidArgument, "Malformed entry id");
        staged.created_at = staged.updated_at = now_seconds();

        const SealedData sealed = CryptoEngine::seal(pack_payload(staged), *record_key_, make_aad(staged.uuid));

        Statement st;
        const char* sql =
            "INSERT INTO entries (uuid, nonce, payload, created_at, updated_at) VALUES (?, ?, ?, ?, ?);";
        if (sqlite3_prepare_v2(db_, sql, -1, &st.stmt, nullptr) != SQLITE_OK) {
            return fail(VaultStatus::Internal, sqlite3_errmsg(db_));
        }
        sqlite3_bind_text(st.stmt, 1, staged.uuid.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st.stmt, 2, sealed.nonce.data(), static_cast<int>(sealed.nonce.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(st.stmt, 3, sealed.ciphertext.data(), static_cast<int>(sealed.ciphertext.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(st.stmt, 4, staged.created_at);
        sqlite3_bind_int64(st.stmt, 5, staged.updated_at);

        const int rc = sqlite3_step(st.stmt);
        if (rc == SQLITE_CONSTRAINT) return fail(VaultStatus::InvalidArgument, "An entry with this id already exists");
        if (rc != SQLITE_DONE) return fail(VaultStatus::IoError, sqlite3_errmsg(db_));

        record = std::move(staged);
    } catch (const std::exception& e) {
        return fail(VaultStatus::Internal, e.what());
    }
    return VaultStatus::Ok;
}

VaultStatus StorageManager::update_entry(VaultRecord& record) {
    if (!db_ || !record_key_) return fail(VaultStatus::NotOpen, {});
    if (record.title.empty() || !is_valid_uuid(record.uuid) || !fields_within_limits(record)) {
        return fail(VaultStatus::InvalidArgument, {});
    }

    try {
        const int64_t updated = now_seconds();
        const SealedData sealed = CryptoEngine::seal(pack_payload(record), *record_key_, make_aad(record.uuid));

        Statement st;
        const char* sql = "UPDATE entries SET nonce = ?, payload = ?, updated_at = ? WHERE uuid = ?;";
        if (sqlite3_prepare_v2(db_, sql, -1, &st.stmt, nullptr) != SQLITE_OK) {
            return fail(VaultStatus::Internal, sqlite3_errmsg(db_));
        }
        sqlite3_bind_blob(st.stmt, 1, sealed.nonce.data(), static_cast<int>(sealed.nonce.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(st.stmt, 2, sealed.ciphertext.data(), static_cast<int>(sealed.ciphertext.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(st.stmt, 3, updated);
        sqlite3_bind_text(st.stmt, 4, record.uuid.c_str(), -1, SQLITE_TRANSIENT);

        if (sqlite3_step(st.stmt) != SQLITE_DONE) return fail(VaultStatus::IoError, sqlite3_errmsg(db_));
        if (sqlite3_changes(db_) != 1) return fail(VaultStatus::NotFound, "Entry not found");
        record.updated_at = updated;
    } catch (const std::exception& e) {
        return fail(VaultStatus::Internal, e.what());
    }
    return VaultStatus::Ok;
}

VaultStatus StorageManager::delete_entry(const std::string& uuid) {
    if (!db_) return fail(VaultStatus::NotOpen, {});
    if (!is_valid_uuid(uuid)) return fail(VaultStatus::InvalidArgument, {});

    Statement st;
    if (sqlite3_prepare_v2(db_, "DELETE FROM entries WHERE uuid = ?;", -1, &st.stmt, nullptr) != SQLITE_OK) {
        return fail(VaultStatus::Internal, sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(st.stmt, 1, uuid.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.stmt) != SQLITE_DONE) return fail(VaultStatus::IoError, sqlite3_errmsg(db_));
    if (sqlite3_changes(db_) != 1) return fail(VaultStatus::NotFound, "Entry not found");
    return VaultStatus::Ok;
}
