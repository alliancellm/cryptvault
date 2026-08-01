#ifndef STORAGE_MANAGER_HPP
#define STORAGE_MANAGER_HPP

#include "secure_allocator.hpp"
#include "crypto_engine.hpp"
#include <sqlite3.h>
#include <string>
#include <vector>
#include <span>
#include <array>
#include <cstdint>

struct VaultRecord {
    std::string uuid;
    SecureString title;
    SecureString username;
    SecureString password;
    std::string url;
    SecureString notes;
    std::string category;
    int64_t updated_at = 0;
};

class StorageManager {
private:
    sqlite3* db = nullptr;
    std::array<uint8_t, 32> master_key_{};

    bool configure_sqlcipher(const std::string& key_hex);
    bool create_tables();
    std::string get_salt_path(const std::string& db_path);

public:
    ~StorageManager();

    bool create_new_vault(
        const std::string& db_path,
        const SecureString& master_password
    );

    bool open_vault(
        const std::string& db_path,
        const SecureString& master_password
    );

    bool add_entry(const VaultRecord& record);
    bool get_all_entries(std::vector<VaultRecord>& records);
    bool delete_entry(const std::string& uuid);
    void close();
};

#endif
