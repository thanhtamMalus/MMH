cmake_minimum_required(VERSION 3.16)
project(lab05_hash LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Put all built executables and shared/import libraries into ${CMAKE_BINARY_DIR}/bin
set(LAB05_BIN_DIR "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${LAB05_BIN_DIR}")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${LAB05_BIN_DIR}")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${LAB05_BIN_DIR}")

foreach(CONF ${CMAKE_CONFIGURATION_TYPES})
    string(TOUPPER "${CONF}" CONF_UPPER)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${CONF_UPPER} "${LAB05_BIN_DIR}")
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_${CONF_UPPER} "${LAB05_BIN_DIR}")
    set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY_${CONF_UPPER} "${LAB05_BIN_DIR}")
endforeach()

find_package(OpenSSL 3.0 REQUIRED)

# Shared library: hash (libhash.so on Linux, hash.dll on Windows)
add_library(hash SHARED
    core/src/hash.cpp
)

target_include_directories(hash
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/core/include"
)

target_compile_definitions(hash
    PRIVATE
        HASH_BUILDING_DLL
)

target_link_libraries(hash
    PRIVATE
        OpenSSL::Crypto
)

if(WIN32)
    # Ensure the DLL is named hash.dll even on MinGW (no "lib" prefix)
    set_target_properties(hash PROPERTIES PREFIX "")
else()
    set_target_properties(hash PROPERTIES
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
    )
endif()

if(MSVC)
    target_compile_options(hash PRIVATE /W4)
else()
    target_compile_options(hash PRIVATE -Wall -Wextra -Wpedantic)
endif()

# CLI executable: hashcli
add_executable(hashcli
    core/src/hashcli.cpp
)

target_link_libraries(hashcli
    PRIVATE
        hash
)

if(NOT WIN32)
    set_target_properties(hashcli PROPERTIES
        BUILD_RPATH "$ORIGIN"
        INSTALL_RPATH "$ORIGIN"
    )
endif()

if(MSVC)
    target_compile_options(hashcli PRIVATE /W4)
else()
    target_compile_options(hashcli PRIVATE -Wall -Wextra -Wpedantic)
endif()
