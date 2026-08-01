cmake_minimum_required(VERSION 3.22)
project(OfflineVault VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

add_compile_options(-Wall -Wextra -Wpedantic -Werror=vla)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBSODIUM REQUIRED libsodium)
pkg_check_modules(SQLCIPHER REQUIRED sqlcipher)
find_package(OpenSSL 3.0 REQUIRED)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)

include_directories(
    include
    ${LIBSODIUM_INCLUDE_DIRS}
    ${SQLCIPHER_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIR}
)

add_executable(offline_vault
    include/gui_window.hpp
    src/crypto_engine.cpp
    src/storage_manager.cpp
    src/clipboard_manager.cpp
    src/gui_window.cpp
    src/main.cpp
)

target_link_libraries(offline_vault PRIVATE
    Qt${QT_VERSION_MAJOR}::Widgets
    ${LIBSODIUM_LIBRARIES}
    ${SQLCIPHER_LIBRARIES}
    OpenSSL::Crypto
)
