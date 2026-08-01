#include "storage_manager.hpp"
#include <sstream>
#include <iomanip>
#include <fstream>
#include <iostream>
#include <cstring>
#include <sodium.h>

StorageManager::~StorageManager() {
    close();
}

void StorageManager::close() {
    if (db) {
        sqlite3_close(db);
        db = nullptr;
    }
    sodium_memzero(master_key_.data(), master_key_.size());
}

static std::string to_hex(std::span<const uint8_t> bytes) {
    std::ostringstream oss;
    for (uint8_t b : bytes) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

static SecureVector pack_payload(const SecureString& t, const SecureString& u, const SecureString& p, const SecureString& n) {
    SecureVector out;
    auto append_str = [&](const SecureString& s) {
        uint32_t len = static_cast<uint32_t>(s.size());
        const uint8_t* len_bytes = reinterpret_cast<const uint8_t*>(&len);
        out.insert(out.end(), len_bytes, len_bytes + sizeof(len));
        out.insert(out.end(), s.begin(), s.end());
    };
    append_str(t);
    append_str(u);
    append_str(p);
    append_str(n);
    return out;
}

static bool unpack_payload(const SecureVector& in, SecureString& t, SecureString& u, SecureString& p, SecureString& n) {
    size_t offset = 0;
    auto read_str = [&](SecureString& s) -> bool {
        if (offset + sizeof(uint32_t) > in.size()) return false;
        uint32_t len = 0;
        std::memcpy(&len, in.data() + offset, sizeof(uint32_t));
        offset += sizeof(uint32_t);
        if (offset + len > in.size()) return false;
        s = SecureString(reinterpret_cast<const char*>(in.data() + offset), len);
        offset += len;
        return true;
    };
    return read_str(t) && read_str(u) && read_str(p) && read_str(n);
}

std::string StorageManager::get_salt_path(const std::string& db_path) {
    return db_path + ".salt";
}

bool StorageManager::configure_sqlcipher(const std::string& key_hex) {
    std::string pragma_key = "PRAGMA key = \"x'" + key_hex + "'\";";
    if (sqlite3_exec(db, pragma_key.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    if (sqlite3_exec(db, "PRAGMA cipher_page_size = 4096;", nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    if (sqlite3_exec(db, "PRAGMA kdf_iter = 256000;", nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    if (sqlite3_exec(db, "PRAGMA cipher_hmac_algorithm = HMAC_SHA512;", nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    if (sqlite3_exec(db, "PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;", nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    return true;
}

bool StorageManager::create_tables() {
    const char* sql_entries = 
        "CREATE TABLE IF NOT EXISTS vault_entries ("
        "uuid TEXT PRIMARY KEY,"
        "title BLOB NOT NULL,"
        "username BLOB NOT NULL,"
        "password BLOB NOT NULL,"
        "url TEXT,"
        "notes BLOB,"
        "nonce BLOB NOT NULL,"
        "auth_tag BLOB NOT NULL,"
        "category TEXT NOT NULL,"
        "updated_at INTEGER NOT NULL);";

    return (sqlite3_exec(db, sql_entries, nullptr, nullptr, nullptr) == SQLITE_OK);
}

bool StorageManager::create_new_vault(const std::string& db_path, const SecureString& master_password) {
    close();

    std::array<uint8_t, 16> salt;
    CryptoEngine::generate_random_bytes(salt);

    std::string salt_file = get_salt_path(db_path);
    std::ofstream sf(salt_file, std::ios::binary);
    if (!sf.is_open()) return false;
    sf.write(reinterpret_cast<const char*>(salt.data()), salt.size());
    sf.close();

    master_key_ = CryptoEngine::derive_key(master_password, salt);
    std::string key_hex = to_hex(master_key_);

    if (sqlite3_open(db_path.c_str(), &db) != SQLITE_OK) return false;
    if (!configure_sqlcipher(key_hex)) { close(); return false; }
    if (!create_tables()) { close(); return false; }

    return true;
}

bool StorageManager::open_vault(const std::string& db_path, const SecureString& master_password) {
    close();

    sqlite3* temp_db = nullptr;
    if (sqlite3_open_v2(db_path.c_str(), &temp_db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) return false;

    sqlite3_stmt* stmt = nullptr;
    const char* fetch_salt_sql = "SELECT kdf_salt FROM vault_metadata WHERE id = 1;";
    
    std::array<uint8_t, 16> salt;
    bool salt_found = false;

    if (sqlite3_prepare_v2(temp_db, fetch_salt_sql, -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const void* blob = sqlite3_column_blob(stmt, 0);
            int bytes = sqlite3_column_bytes(stmt, 0);
            if (bytes == 16) {
                std::memcpy(salt.data(), blob, 16);
                salt_found = true;
            }
        }
        sqlite3_finalize(stmt);
    }
    sqlite3_close(temp_db);

    if (!salt_found) return false;

    auto master_key = CryptoEngine::derive_key(master_password, salt);
    std::string key_hex = to_hex(master_key);

    if (sqlite3_open(db_path.c_str(), &db) != SQLITE_OK) return false;
    if (!configure_sqlcipher(key_hex)) { close(); return false; }

    const char* test_query = "SELECT count(*) FROM sqlite_master;";
    if (sqlite3_exec(db, test_query, nullptr, nullptr, nullptr) != SQLITE_OK) {
        close();
        return false;
    }

    set_master_key(master_key);
    return true;
}

void StorageManager::set_master_key(std::span<const uint8_t, 32> key) {
    std::memcpy(master_key_.data(), key.data(), 32);
}

void StorageManager::unpack_payload(const SecureVector& payload, SecureString& title, SecureString& username, SecureString& password, SecureString& notes) {
    std::string data(payload.begin(), payload.end());
    size_t pos1 = data.find('\n');
    size_t pos2 = data.find('\n', pos1 + 1);
    size_t pos3 = data.find('\n', pos2 + 1);
    
    if (pos1 != std::string::npos && pos2 != std::string::npos && pos3 != std::string::npos) {
        title = SecureString(data.begin(), data.begin() + pos1);
        username = SecureString(data.begin() + pos1 + 1, data.begin() + pos2);
        password = SecureString(data.begin() + pos2 + 1, data.begin() + pos3);
        notes = SecureString(data.begin() + pos3 + 1, data.end());
    }
}

bool StorageManager::add_entry(const VaultRecord& record) {
    if (!db) return false;

    SecureVector title_vec(record.title.begin(), record.title.end());
    SecureVector username_vec(record.username.begin(), record.username.end());
    SecureVector password_vec(record.password.begin(), record.password.end());
    SecureVector notes_vec(record.notes.begin(), record.notes.end());

    CryptoResult title_crypto = CryptoEngine::encrypt(title_vec, master_key_);
    CryptoResult username_crypto = CryptoEngine::encrypt(username_vec, master_key_);
    CryptoResult password_crypto = CryptoEngine::encrypt(password_vec, master_key_);
    CryptoResult notes_crypto = CryptoEngine::encrypt(notes_vec, master_key_);

    const char* insert_sql = 
        "INSERT INTO vault_entries (uuid, title, username, password, url, notes, nonce, auth_tag, category, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%s', 'now'));";

    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, insert_sql, -1, &stmt, nullptr) != SQLITE_OK) return false;

    sqlite3_bind_text(stmt, 1, record.uuid.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 2, title_crypto.ciphertext.data(), title_crypto.ciphertext.size(), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 3, username_crypto.ciphertext.data(), username_crypto.ciphertext.size(), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 4, password_crypto.ciphertext.data(), password_crypto.ciphertext.size(), SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, record.url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 6, notes_crypto.ciphertext.data(), notes_crypto.ciphertext.size(), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 7, title_crypto.nonce.data(), title_crypto.nonce.size(), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 8, title_crypto.tag.data(), title_crypto.tag.size(), SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, record.category.c_str(), -1, SQLITE_TRANSIENT);

    bool status = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return status;
}

bool StorageManager::get_all_entries(std::vector<VaultRecord>& records) {
    records.clear();
    if (!db) return false;

    const char* select_sql = "SELECT uuid, title, username, password, url, notes, nonce, auth_tag, category, updated_at FROM vault_entries ORDER BY updated_at DESC;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, select_sql, -1, &stmt, nullptr) != SQLITE_OK) return false;

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        VaultRecord rec;
        rec.uuid = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));

        const uint8_t* title_cipher = static_cast<const uint8_t*>(sqlite3_column_blob(stmt, 1));
        int title_len = sqlite3_column_bytes(stmt, 1);

        const uint8_t* username_cipher = static_cast<const uint8_t*>(sqlite3_column_blob(stmt, 2));
        int username_len = sqlite3_column_bytes(stmt, 2);

        const uint8_t* password_cipher = static_cast<const uint8_t*>(sqlite3_column_blob(stmt, 3));
        int password_len = sqlite3_column_bytes(stmt, 3);

        rec.url = sqlite3_column_text(stmt, 4) ? reinterpret_cast<const char*>(sqlite3_column_text(stmt, 4)) : "";

        const uint8_t* notes_cipher = static_cast<const uint8_t*>(sqlite3_column_blob(stmt, 5));
        int notes_len = sqlite3_column_bytes(stmt, 5);

        const uint8_t* nonce_data = static_cast<const uint8_t*>(sqlite3_column_blob(stmt, 6));
        int nonce_len = sqlite3_column_bytes(stmt, 6);

        const uint8_t* tag_data = static_cast<const uint8_t*>(sqlite3_column_blob(stmt, 7));
        int tag_len = sqlite3_column_bytes(stmt, 7);

        rec.category = sqlite3_column_text(stmt, 8) ? reinterpret_cast<const char*>(sqlite3_column_text(stmt, 8)) : "General";
        rec.updated_at = sqlite3_column_int64(stmt, 9);

        std::array<uint8_t, 12> nonce_arr;
        std::array<uint8_t, 16> tag_arr;
        std::memcpy(nonce_arr.data(), nonce_data, 12);
        std::memcpy(tag_arr.data(), tag_data, 16);

        if (title_len > 0) {
            std::span<const uint8_t> title_span(title_cipher, title_len);
            SecureVector decrypted = CryptoEngine::decrypt(title_span, master_key_, nonce_arr, tag_arr);
            rec.title = SecureString(decrypted.begin(), decrypted.end());
        }
        if (username_len > 0) {
            std::span<const uint8_t> username_span(username_cipher, username_len);
            SecureVector decrypted = CryptoEngine::decrypt(username_span, master_key_, nonce_arr, tag_arr);
            rec.username = SecureString(decrypted.begin(), decrypted.end());
        }
        if (password_len > 0) {
            std::span<const uint8_t> password_span(password_cipher, password_len);
            SecureVector decrypted = CryptoEngine::decrypt(password_span, master_key_, nonce_arr, tag_arr);
            rec.password = SecureString(decrypted.begin(), decrypted.end());
        }
        if (notes_len > 0) {
            std::span<const uint8_t> notes_span(notes_cipher, notes_len);
            SecureVector decrypted = CryptoEngine::decrypt(notes_span, master_key_, nonce_arr, tag_arr);
            rec.notes = SecureString(decrypted.begin(), decrypted.end());
        }
        records.push_back(rec);
    }
    sqlite3_finalize(stmt);
    return true;
}

bool StorageManager::delete_entry(const std::string& uuid) {
    if (!db) return false;
    const char* del_sql = "DELETE FROM vault_entries WHERE uuid = ?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, del_sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, uuid.c_str(), -1, SQLITE_TRANSIENT);
    bool status = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return status;
}

bool StorageManager::update_entry(const VaultRecord& record) {
    if (!db) return false;
    
    SecureVector title_vec(record.title.begin(), record.title.end());
    SecureVector username_vec(record.username.begin(), record.username.end());
    SecureVector password_vec(record.password.begin(), record.password.end());
    SecureVector notes_vec(record.notes.begin(), record.notes.end());
    
    CryptoResult title_crypto = CryptoEngine::encrypt(title_vec, master_key_);
    CryptoResult username_crypto = CryptoEngine::encrypt(username_vec, master_key_);
    CryptoResult password_crypto = CryptoEngine::encrypt(password_vec, master_key_);
    CryptoResult notes_crypto = CryptoEngine::encrypt(notes_vec, master_key_);
    
    const char* update_sql = 
        "UPDATE vault_entries SET title=?, username=?, password=?, url=?, notes=?, nonce=?, auth_tag=?, category=?, updated_at=strftime('%s', 'now') WHERE uuid=?;";
    
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, update_sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    
    sqlite3_bind_blob(stmt, 1, title_crypto.ciphertext.data(), title_crypto.ciphertext.size(), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 2, username_crypto.ciphertext.data(), username_crypto.ciphertext.size(), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 3, password_crypto.ciphertext.data(), password_crypto.ciphertext.size(), SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, record.url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 5, notes_crypto.ciphertext.data(), notes_crypto.ciphertext.size(), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 6, title_crypto.nonce.data(), title_crypto.nonce.size(), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 7, title_crypto.tag.data(), title_crypto.tag.size(), SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, record.category.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, record.uuid.c_str(), -1, SQLITE_TRANSIENT);
    
    bool status = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return status;
}
