cmake_minimum_required(VERSION 3.22)
project(CryptVault
    VERSION 1.0.0
    DESCRIPTION "Offline password manager for Linux"
    HOMEPAGE_URL "https://github.com/alliancellm/cryptvault"
    LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(WARNING "CryptVault is developed and tested on Linux only. Other platforms are unsupported.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(CRYPTVAULT_BUILD_TESTS "Build unit tests" ON)
option(CRYPTVAULT_BUILD_GUI "Build the Qt desktop application" ON)
option(CRYPTVAULT_HARDENING "Enable compiler/linker hardening flags" ON)

include(GNUInstallDirs)
include(CheckCXXCompilerFlag)
include(CheckPIESupported)

# ---------------------------------------------------------------- dependencies
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium>=1.0.18)
# sqlcipher.pc reports the bundled SQLite version, not the SQLCipher version,
# so no minimum is requested here; SQLCipher support is verified at runtime.
pkg_check_modules(SQLCIPHER REQUIRED IMPORTED_TARGET sqlcipher)

# ------------------------------------------------------- warnings & hardening
add_library(cryptvault_options INTERFACE)
target_compile_options(cryptvault_options INTERFACE
    -Wall -Wextra -Wpedantic -Wshadow -Wnon-virtual-dtor
    -Werror=vla -Werror=format-security -Werror=return-type)

if(CRYPTVAULT_HARDENING)
    check_pie_supported()
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)

    target_compile_options(cryptvault_options INTERFACE
        -fstack-protector-strong
        $<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3>)

    check_cxx_compiler_flag(-fstack-clash-protection HAVE_STACK_CLASH_PROTECTION)
    if(HAVE_STACK_CLASH_PROTECTION)
        target_compile_options(cryptvault_options INTERFACE -fstack-clash-protection)
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i[3-6]86")
        check_cxx_compiler_flag(-fcf-protection HAVE_CF_PROTECTION)
        if(HAVE_CF_PROTECTION)
            target_compile_options(cryptvault_options INTERFACE -fcf-protection)
        endif()
    endif()
    target_link_options(cryptvault_options INTERFACE
        -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
endif()

# ------------------------------------------------------------------ core lib
add_library(cryptvault_core STATIC
    include/secure_allocator.hpp
    include/crypto_engine.hpp
    include/storage_manager.hpp
    src/crypto_engine.cpp
    src/storage_manager.cpp
)
target_include_directories(cryptvault_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
# Exposes sqlite3_key_v2() from the SQLCipher header.
target_compile_definitions(cryptvault_core PUBLIC SQLITE_HAS_CODEC)
target_link_libraries(cryptvault_core
    PUBLIC PkgConfig::SODIUM PkgConfig::SQLCIPHER
    PRIVATE cryptvault_options)

# --------------------------------------------------------------- application
if(CRYPTVAULT_BUILD_GUI)
    find_package(Qt6 6.4 REQUIRED COMPONENTS Widgets Concurrent)
    set(CMAKE_AUTOMOC ON)

    add_executable(cryptvault
        include/clipboard_manager.hpp
        include/entry_dialog.hpp
        include/gui_window.hpp
        include/ui_common.hpp
        src/clipboard_manager.cpp
        src/entry_dialog.cpp
        src/gui_window.cpp
        src/main.cpp
        src/ui_common.cpp
    )
    target_compile_definitions(cryptvault PRIVATE
        CRYPTVAULT_VERSION="${PROJECT_VERSION}")
    target_link_libraries(cryptvault PRIVATE
        cryptvault_core cryptvault_options Qt6::Widgets Qt6::Concurrent)

    install(TARGETS cryptvault RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(FILES packaging/io.github.alliancellm.CryptVault.desktop
            DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
endif()

# --------------------------------------------------------------------- tests
if(CRYPTVAULT_BUILD_TESTS)
    enable_testing()
    add_executable(cryptvault_tests tests/test_core.cpp)
    target_link_libraries(cryptvault_tests PRIVATE cryptvault_core cryptvault_options)
    add_test(NAME core COMMAND cryptvault_tests)
    set_tests_properties(core PROPERTIES TIMEOUT 120)
endif()
