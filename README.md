# CryptVault

CryptVault is an offline, local-only encrypted password manager for Linux written in C++20 and Qt 6. It stores credentials in a single encrypted SQLCipher database with per-entry authenticated encryption and no network access.

## Platform Support

**Linux only.** CryptVault is developed and tested on Linux (X11 and Wayland). It relies on Linux process hardening (`prctl(PR_SET_DUMPABLE, 0)`, `RLIMIT_CORE`), POSIX file creation flags (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600` permissions), and Linux desktop conventions (XDG data directories, `x-kde-passwordManagerHint` clipboard metadata). Windows and macOS are not currently supported.

## Features

- **Single-file encrypted vault:** Stores all vault data in a single SQLCipher 4 database (`~/.local/share/CryptVault/vault.db` by default, or any user-chosen path).
- **Two-layer encryption with key separation:**
  - Master key derived with **Argon2id** (`opslimit = 3`, `256 MiB` memory) using the 16-byte random salt stored in the SQLCipher header.
  - Independent 256-bit subkeys derived via **BLAKE2b KDF** (`crypto_kdf`): one for SQLCipher database encryption and one for per-entry encryption.
  - Each entry's fields (title, username, password, URL, notes, category) are packed and encrypted with **XChaCha20-Poly1305** using a random 192-bit nonce and bound to the entry's UUID v4 via Associated Data (AAD) to prevent cross-row ciphertext swapping.
- **Memory & process hygiene:**
  - Master/subkey material lives in `sodium_malloc()` guarded, `mlock()`ed memory and is zeroed on lock or exit.
  - Sensitive strings use a vector-backed `SecureString` (avoiding `std::string` small-string optimization) with `sodium_memzero()` on deallocation.
  - Core dumps and non-privileged `ptrace` attachment are disabled at startup via `prctl(PR_SET_DUMPABLE, 0)` and `setrlimit(RLIMIT_CORE, 0)`.
- **Safe clipboard handling:** Copies secrets via Qt's `QMimeData` with `x-kde-passwordManagerHint: secret`, automatically revokes and clears them after 30 seconds (with a live countdown and "Clear now" action), and never overwrites unrelated clipboard contents.
- **Desktop workflow:** Light/dark theme following the system color scheme, full CRUD (add, view, edit, delete with confirmation), live search and category filtering, password generator with configurable length and symbols, entropy estimate meter, keyboard shortcuts (`Ctrl+N`, `Ctrl+F`, `Ctrl+L`), and 5-minute inactivity auto-lock.

## Security Notes

- CryptVault does not connect to the network, sync to the cloud, or collect telemetry.
- Existing vaults are never overwritten on a failed unlock attempt; new vaults are created with `O_EXCL | O_NOFOLLOW` and `0600` file permissions.
- Qt widgets (`QLineEdit`, `QPlainTextEdit`, `QLabel`) internally manage `QString` buffers that cannot be guaranteed to be wiped by `sodium_memzero()`. Lock the vault when not in use and rely on full-disk encryption for defense in depth.
- If you forget your master password, your vault cannot be recovered.

## Dependencies

- C++20 compiler (GCC 11+ or Clang 14+)
- CMake 3.22+ and Ninja (or Make)
- `pkg-config`
- `libsodium` (>= 1.0.18)
- `sqlcipher` (4.x)
- `Qt 6` (>= 6.4, `Widgets` and `Concurrent` components)

### Installing dependencies

**Arch / CachyOS:**
```bash
sudo pacman -S base-devel cmake ninja pkgconf libsodium sqlcipher qt6-base
```

**Debian / Ubuntu:**
```bash
sudo apt install build-essential cmake ninja-build pkg-config libsodium-dev libsqlcipher-dev qt6-base-dev
```

**Fedora:**
```bash
sudo dnf install gcc-c++ cmake ninja-build pkgconf-pkg-config libsodium-devel sqlcipher-devel qt6-qtbase-devel
```

## Building & Testing

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

To run the application:
```bash
./build/cryptvault
```

To install system-wide (binary + `.desktop` launcher):
```bash
sudo cmake --install build
```

### Build Options

| Option | Default | Description |
| --- | --- | --- |
| `CRYPTVAULT_BUILD_GUI` | `ON` | Build the Qt 6 desktop application |
| `CRYPTVAULT_BUILD_TESTS` | `ON` | Build the core crypto and storage unit test suite |
| `CRYPTVAULT_HARDENING` | `ON` | Enable PIE, stack protector, `_FORTIFY_SOURCE=3`, Full RELRO, and non-executable stack |

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
