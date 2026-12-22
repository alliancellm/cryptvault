// Unit tests for the non-GUI core (crypto + storage).
// Self-contained on purpose: no test framework dependency.

#include "crypto_engine.hpp"
#include "secure_allocator.hpp"
#include "storage_manager.hpp"

#include <sodium.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        ++g_checks;                                                                      \
        if (!(cond)) {                                                                   \
            ++g_failures;                                                                \
            std::fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
        }                                                                                \
    } while (0)

// Fast Argon2id parameters so the suite runs in seconds.
static constexpr KdfParams kTestKdf{2ULL, 8ULL * 1024 * 1024};

static SecureString S(const char* s) { return SecureString(std::string_view(s)); }

struct TempDir {
    fs::path path;
    TempDir() {
        char tmpl[] = "/tmp/cryptvault-test-XXXXXX";
        const char* p = ::mkdtemp(tmpl);
        if (!p) {
            std::perror("mkdtemp");
            std::exit(2);
        }
        path = p;
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    std::string file(const char* name) const { return (path / name).string(); }
};

static std::vector<uint8_t> read_file(const std::string& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

static bool contains(const std::vector<uint8_t>& hay, std::string_view needle) {
    if (needle.empty() || hay.size() < needle.size()) return false;
    for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        if (std::memcmp(hay.data() + i, needle.data(), needle.size()) == 0) return true;
    }
    return false;
}

static VaultRecord sample_record(const char* title = "GitHub") {
    VaultRecord r;
    r.title = S(title);
    r.username = S("octocat");
    r.password = S("correct horse battery staple");
    r.url = S("https://github.com");
    r.notes = S("2FA codes are in the safe.\nLine two: \xC3\xA7\xC4\x9F\xC3\xBC");  // UTF-8
    r.category = S("Work");
    return r;
}

// ------------------------------------------------------------------- tests

static void test_secure_string() {
    SecureString a = S("short");  // would be SSO in std::string
    CHECK(a.size() == 5);
    CHECK(std::strcmp(a.c_str(), "short") == 0);
    SecureString b = a;
    CHECK(a == b);
    b.push_back('!');
    CHECK(a != b);
    CHECK(b.view() == "short!");
    SecureString c = std::move(b);
    CHECK(b.empty());
    CHECK(c.view() == "short!");
    c.clear();
    CHECK(c.empty());
    CHECK(c.c_str()[0] == '\0');
    // Self-assignment and null/empty assign must remain safe.
    SecureString self = S("self-test");
    self.assign(self.data(), self.size());
    CHECK(self.view() == "self-test");
    self.assign(self.data() + 5, 4);
    CHECK(self.view() == "test");
    self.assign(nullptr, 0);
    CHECK(self.empty());

    SecureString empty;
    CHECK(empty.size() == 0 && empty.data() != nullptr);
}

static void test_aead_roundtrip_and_tamper() {
    SecretKey key;
    CryptoEngine::random_bytes(std::span<uint8_t>(key.data(), SecretKey::kSize));
    const std::string msg = "attack at dawn";
    const std::vector<uint8_t> pt(msg.begin(), msg.end());
    const std::vector<uint8_t> aad = {'i', 'd', '1'};

    SealedData sealed = CryptoEngine::seal(pt, key, aad);
    CHECK(sealed.ciphertext.size() == pt.size() + 16);

    auto opened = CryptoEngine::open(sealed.ciphertext, sealed.nonce, key, aad);
    CHECK(opened.has_value());
    CHECK(opened && std::equal(opened->begin(), opened->end(), pt.begin(), pt.end()));

    // Wrong AAD
    const std::vector<uint8_t> other_aad = {'i', 'd', '2'};
    CHECK(!CryptoEngine::open(sealed.ciphertext, sealed.nonce, key, other_aad).has_value());

    // Flipped ciphertext bit
    auto bad = sealed.ciphertext;
    bad[0] ^= 1;
    CHECK(!CryptoEngine::open(bad, sealed.nonce, key, aad).has_value());

    // Flipped tag bit
    bad = sealed.ciphertext;
    bad.back() ^= 0x80;
    CHECK(!CryptoEngine::open(bad, sealed.nonce, key, aad).has_value());

    // Wrong key
    SecretKey other;
    CryptoEngine::random_bytes(std::span<uint8_t>(other.data(), SecretKey::kSize));
    CHECK(!CryptoEngine::open(sealed.ciphertext, sealed.nonce, other, aad).has_value());

    // Malformed sizes never crash
    CHECK(!CryptoEngine::open(std::span<const uint8_t>(), sealed.nonce, key, aad).has_value());
    CHECK(!CryptoEngine::open(sealed.ciphertext, std::span<const uint8_t>(sealed.nonce.data(), 12), key, aad).has_value());

    // Nonces are random
    SealedData sealed2 = CryptoEngine::seal(pt, key, aad);
    CHECK(sealed.nonce != sealed2.nonce);

    // Moved-from SecretKey is rejected cleanly instead of dereferencing null.
    SecretKey moved_out;
    SecretKey receiver = std::move(moved_out);
    CHECK(!moved_out.valid() && receiver.valid());
    bool threw_seal = false;
    try {
        (void)CryptoEngine::seal(pt, moved_out, aad);
    } catch (const std::invalid_argument&) {
        threw_seal = true;
    }
    CHECK(threw_seal);
    CHECK(!CryptoEngine::open(sealed.ciphertext, sealed.nonce, moved_out, aad).has_value());
    bool threw_subkey = false;
    try {
        (void)CryptoEngine::derive_subkey(moved_out, 1, "CVdbkey1");
    } catch (const std::invalid_argument&) {
        threw_subkey = true;
    }
    CHECK(threw_subkey);

    // Empty plaintext is fine
    SealedData empty = CryptoEngine::seal(std::span<const uint8_t>(), key, aad);
    auto empty_open = CryptoEngine::open(empty.ciphertext, empty.nonce, key, aad);
    CHECK(empty_open.has_value() && empty_open->empty());
}

static void test_kdf() {
    std::array<uint8_t, 16> salt{};
    CryptoEngine::random_bytes(salt);
    auto k1 = CryptoEngine::derive_master_key(S("pw"), salt, kTestKdf.ops_limit, kTestKdf.mem_limit);
    auto k2 = CryptoEngine::derive_master_key(S("pw"), salt, kTestKdf.ops_limit, kTestKdf.mem_limit);
    auto k3 = CryptoEngine::derive_master_key(S("pw2"), salt, kTestKdf.ops_limit, kTestKdf.mem_limit);
    CHECK(sodium_memcmp(k1.data(), k2.data(), 32) == 0);
    CHECK(sodium_memcmp(k1.data(), k3.data(), 32) != 0);

    auto s1 = CryptoEngine::derive_subkey(k1, 1, "CVdbkey1");
    auto s2 = CryptoEngine::derive_subkey(k1, 2, "CVrecky1");
    CHECK(sodium_memcmp(s1.data(), s2.data(), 32) != 0);
    CHECK(sodium_memcmp(s1.data(), k1.data(), 32) != 0);

    bool threw = false;
    try {
        (void)CryptoEngine::derive_subkey(k1, 1, "short");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);
}

static void test_password_generator_and_uuid() {
    for (std::size_t len : {4u, 20u, 64u}) {
        auto pw = CryptoEngine::generate_password(len, true);
        CHECK(pw.size() == len);
    }
    CHECK(CryptoEngine::generate_password(1).size() == 4);      // clamped
    CHECK(CryptoEngine::generate_password(10000).size() == 256); // clamped

    auto alnum = CryptoEngine::generate_password(200, false);
    bool only_alnum = true;
    for (char c : alnum.view()) {
        if (!std::isalnum(static_cast<unsigned char>(c))) only_alnum = false;
    }
    CHECK(only_alnum);
    CHECK(CryptoEngine::generate_password(32) != CryptoEngine::generate_password(32));

    const std::string u = CryptoEngine::generate_uuid();
    CHECK(u.size() == 36);
    CHECK(u[14] == '4');
    CHECK(u[19] == '8' || u[19] == '9' || u[19] == 'a' || u[19] == 'b');
    CHECK(u != CryptoEngine::generate_uuid());

    CHECK(CryptoEngine::estimate_entropy_bits("") == 0.0);
    CHECK(CryptoEngine::estimate_entropy_bits("aaaaaaaa") < CryptoEngine::estimate_entropy_bits("aZ3$kq9!"));
    CHECK(CryptoEngine::estimate_entropy_bits(CryptoEngine::generate_password(20).view()) > 100.0);
}

static void test_payload_codec() {
    VaultRecord r = sample_record();
    SecureVector packed = StorageManager::pack_payload(r);

    VaultRecord out;
    CHECK(StorageManager::unpack_payload(packed, out));
    CHECK(out.title == r.title && out.username == r.username && out.password == r.password);
    CHECK(out.url == r.url && out.notes == r.notes && out.category == r.category);

    // Truncation at every length must be rejected, never crash.
    bool all_rejected = true;
    for (std::size_t n = 0; n < packed.size(); ++n) {
        SecureVector cut(packed.begin(), packed.begin() + static_cast<std::ptrdiff_t>(n));
        VaultRecord tmp;
        if (StorageManager::unpack_payload(cut, tmp)) all_rejected = false;
    }
    CHECK(all_rejected);

    // Trailing garbage, wrong version and huge length are rejected.
    SecureVector extra = packed;
    extra.push_back(0);
    CHECK(!StorageManager::unpack_payload(extra, out));
    SecureVector wrong_version = packed;
    wrong_version[0] = 99;
    CHECK(!StorageManager::unpack_payload(wrong_version, out));
    SecureVector huge = packed;
    huge[1] = huge[2] = huge[3] = huge[4] = 0xFF;
    CHECK(!StorageManager::unpack_payload(huge, out));

    // Empty fields round-trip.
    VaultRecord minimal;
    minimal.title = S("x");
    VaultRecord minimal_out;
    CHECK(StorageManager::unpack_payload(StorageManager::pack_payload(minimal), minimal_out));
    CHECK(minimal_out.title == minimal.title && minimal_out.password.empty());
}

static void test_vault_lifecycle() {
    TempDir dir;
    const std::string path = dir.file("vault.db");

    {
        StorageManager sm(kTestKdf);
        CHECK(sm.open_vault(path, S("pw")) == VaultStatus::NotFound);
        CHECK(sm.create_vault(path, S("")) == VaultStatus::InvalidArgument);
        CHECK(!fs::exists(path));
        CHECK(sm.create_vault(path, S("master-pass-1")) == VaultStatus::Ok);
        CHECK(sm.is_open());

        struct stat st {};
        CHECK(::stat(path.c_str(), &st) == 0);
        CHECK((st.st_mode & 0777) == 0600);

        std::vector<VaultRecord> rows;
        CHECK(sm.load_entries(rows) == VaultStatus::Ok);
        CHECK(rows.empty());

        VaultRecord a = sample_record("Alpha");
        CHECK(sm.add_entry(a) == VaultStatus::Ok);
        CHECK(a.uuid.size() == 36);
        CHECK(a.created_at > 0 && a.updated_at == a.created_at);

        VaultRecord b = sample_record("Bravo");
        b.password = S("p");
        CHECK(sm.add_entry(b) == VaultStatus::Ok);

        VaultRecord dup = sample_record("Dup");
        dup.uuid = a.uuid;
        CHECK(sm.add_entry(dup) == VaultStatus::InvalidArgument);

        VaultRecord no_title = sample_record("");
        CHECK(sm.add_entry(no_title) == VaultStatus::InvalidArgument);

        VaultRecord bad_id = sample_record("Bad");
        bad_id.uuid = "x'; DROP TABLE entries; --";
        CHECK(sm.add_entry(bad_id) == VaultStatus::InvalidArgument);

        a.password = S("new secret");
        CHECK(sm.update_entry(a) == VaultStatus::Ok);

        VaultRecord ghost = sample_record("Ghost");
        ghost.uuid = CryptoEngine::generate_uuid();
        CHECK(sm.update_entry(ghost) == VaultStatus::NotFound);
        CHECK(sm.delete_entry(ghost.uuid) == VaultStatus::NotFound);

        CHECK(sm.load_entries(rows) == VaultStatus::Ok);
        CHECK(rows.size() == 2);

        CHECK(sm.delete_entry(b.uuid) == VaultStatus::Ok);
        CHECK(sm.load_entries(rows) == VaultStatus::Ok);
        CHECK(rows.size() == 1);
        CHECK(rows.size() == 1 && rows[0].password == S("new secret"));

        CHECK(sm.create_vault(path, S("other")) == VaultStatus::AlreadyExists);
        CHECK(!sm.is_open());
    }

    // No secret appears in clear in the file.
    const auto bytes_before = read_file(path);
    CHECK(!contains(bytes_before, "octocat"));
    CHECK(!contains(bytes_before, "new secret"));
    CHECK(!contains(bytes_before, "SQLite format 3"));

    {
        StorageManager sm(kTestKdf);
        CHECK(sm.open_vault(path, S("wrong password")) == VaultStatus::WrongPassword);
        CHECK(!sm.is_open());
        std::vector<VaultRecord> rows;
        CHECK(sm.load_entries(rows) == VaultStatus::NotOpen);
    }
    // A failed unlock must not modify the vault (regression: v0 overwrote it).
    CHECK(read_file(path) == bytes_before);

    {
        StorageManager sm(kTestKdf);
        CHECK(sm.open_vault(path, S("master-pass-1")) == VaultStatus::Ok);
        std::vector<VaultRecord> rows;
        std::size_t skipped = 99;
        CHECK(sm.load_entries(rows, &skipped) == VaultStatus::Ok);
        CHECK(skipped == 0);
        CHECK(rows.size() == 1);
        if (!rows.empty()) {
            CHECK(rows[0].title == S("Alpha"));
            CHECK(rows[0].username == S("octocat"));
            CHECK(rows[0].url == S("https://github.com"));
            CHECK(rows[0].category == S("Work"));
        }
        sm.close();
        CHECK(sm.load_entries(rows) == VaultStatus::NotOpen);
    }

    // Different KDF parameters derive a different key -> cannot open.
    {
        StorageManager sm(KdfParams{3ULL, 8ULL * 1024 * 1024});
        CHECK(sm.open_vault(path, S("master-pass-1")) == VaultStatus::WrongPassword);
    }
}

static void test_rejects_bad_files() {
    TempDir dir;
    StorageManager sm(kTestKdf);

    const std::string tiny = dir.file("tiny.db");
    { std::ofstream(tiny, std::ios::binary) << "abc"; }
    CHECK(sm.open_vault(tiny, S("pw")) == VaultStatus::Corrupt);

    const std::string plain = dir.file("plain.db");
    {
        std::ofstream out(plain, std::ios::binary);
        out.write("SQLite format 3\0", 16);
        out << std::string(4080, '\0');
    }
    CHECK(sm.open_vault(plain, S("pw")) == VaultStatus::Corrupt);

    const std::string junk = dir.file("junk.db");
    {
        std::ofstream out(junk, std::ios::binary);
        std::vector<uint8_t> noise(8192);
        CryptoEngine::random_bytes(noise);
        out.write(reinterpret_cast<const char*>(noise.data()), static_cast<std::streamsize>(noise.size()));
    }
    CHECK(sm.open_vault(junk, S("pw")) == VaultStatus::WrongPassword);

    // Symlink planted at the vault path is not followed on creation.
    const std::string target = dir.file("target");
    const std::string link = dir.file("link.db");
    CHECK(::symlink(target.c_str(), link.c_str()) == 0);
    CHECK(sm.create_vault(link, S("pw")) != VaultStatus::Ok);
    CHECK(!fs::exists(target));

    // Missing directory -> I/O error, nothing created.
    CHECK(sm.create_vault(dir.file("missing/dir/vault.db"), S("pw")) == VaultStatus::IoError);
}

static void test_row_swap_detected() {
    // Copying one entry's payload onto another row must fail authentication
    // because the UUID is bound as associated data.
    TempDir dir;
    const std::string path = dir.file("vault.db");
    StorageManager sm(kTestKdf);
    CHECK(sm.create_vault(path, S("pw")) == VaultStatus::Ok);
    VaultRecord a = sample_record("A");
    VaultRecord b = sample_record("B");
    CHECK(sm.add_entry(a) == VaultStatus::Ok);
    CHECK(sm.add_entry(b) == VaultStatus::Ok);
    sm.close();

    // Attacker who knows the database key copies B's ciphertext onto A's row.
    {
        std::array<uint8_t, 16> salt{};
        std::ifstream in(path, std::ios::binary);
        in.read(reinterpret_cast<char*>(salt.data()), 16);
        auto master = CryptoEngine::derive_master_key(S("pw"), salt, kTestKdf.ops_limit, kTestKdf.mem_limit);
        auto db_key = CryptoEngine::derive_subkey(master, 1, "CVdbkey1");
        char hex[65];
        std::string spec = "x'";
        sodium_bin2hex(hex, sizeof(hex), db_key.data(), 32);
        spec += hex;
        sodium_bin2hex(hex, sizeof(hex), salt.data(), 16);
        spec += hex;
        spec += "'";

        sqlite3* raw = nullptr;
        CHECK(sqlite3_open_v2(path.c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
        CHECK(sqlite3_key_v2(raw, "main", spec.data(), static_cast<int>(spec.size())) == SQLITE_OK);
        const std::string sql = "UPDATE entries SET nonce = (SELECT nonce FROM entries WHERE uuid = '" + b.uuid +
                                "'), payload = (SELECT payload FROM entries WHERE uuid = '" + b.uuid +
                                "') WHERE uuid = '" + a.uuid + "';";
        CHECK(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
        CHECK(sqlite3_changes(raw) == 1);
        sqlite3_close(raw);
    }

    CHECK(sm.open_vault(path, S("pw")) == VaultStatus::Ok);
    std::vector<VaultRecord> rows;
    std::size_t skipped = 0;
    CHECK(sm.load_entries(rows, &skipped) == VaultStatus::Ok);
    CHECK(rows.size() == 1);
    CHECK(skipped == 1);
    CHECK(rows.size() == 1 && rows[0].uuid == b.uuid && rows[0].title == S("B"));
}

static void test_default_kdf_profile() {
    // One end-to-end run with the production Argon2id cost (256 MiB).
    TempDir dir;
    const std::string path = dir.file("vault.db");
    StorageManager sm;
    CHECK(sm.create_vault(path, S("production-cost")) == VaultStatus::Ok);
    sm.close();
    CHECK(sm.open_vault(path, S("production-cost")) == VaultStatus::Ok);
}

int main() {
    if (!CryptoEngine::initialize()) {
        std::fprintf(stderr, "libsodium init failed\n");
        return 2;
    }

    const std::vector<std::pair<const char*, std::function<void()>>> tests = {
        {"secure_string", test_secure_string},
        {"aead_roundtrip_and_tamper", test_aead_roundtrip_and_tamper},
        {"kdf", test_kdf},
        {"password_generator_and_uuid", test_password_generator_and_uuid},
        {"payload_codec", test_payload_codec},
        {"vault_lifecycle", test_vault_lifecycle},
        {"rejects_bad_files", test_rejects_bad_files},
        {"row_swap_detected", test_row_swap_detected},
        {"default_kdf_profile", test_default_kdf_profile},
    };

    for (const auto& [name, fn] : tests) {
        const int before = g_failures;
        fn();
        std::printf("[%s] %s\n", g_failures == before ? " OK " : "FAIL", name);
    }
    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
