cmake_minimum_required(VERSION 3.14)
project(KeyDot CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Single-config generators (Makefiles/Ninja on Linux and macOS) default to an
# unoptimised build; make Release the default there.
get_property(KEYDOT_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(NOT KEYDOT_MULTI_CONFIG AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# --- Common Library (Utilities) ---
add_library(keydot_common
    src/common/utils.cpp
    src/common/timer.cpp
    src/common/mapped_file.cpp
    # Add wasm_utils here as it's a shared utility
    src/wasm/wasm_utils.cpp
)
target_include_directories(keydot_common
    PUBLIC
        # This allows includes like <config.h> directly from other common files
        ${CMAKE_CURRENT_SOURCE_DIR}/src/common
        # This allows wasm_scanner to find wasm_utils.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/wasm
)

# --- x86-64 analysis: works on any Image (PE or ELF) ---
add_library(keydot_x64
    src/x64/image.cpp
    src/x64/patterns.cpp
    src/x64/godot_secure.cpp
    src/x64/key_scanner.cpp
)
target_include_directories(keydot_x64
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/includes
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(keydot_x64 PRIVATE keydot_common)

# --- PE Library ---
add_library(keydot_pe
    src/pe/pe_image.cpp
    src/pe/pe_scanner.cpp
)
target_include_directories(keydot_pe
    PUBLIC
        # Add the root include dir for "keydot/pe_scanner.h"
        ${CMAKE_CURRENT_SOURCE_DIR}/includes
    PRIVATE
        # Add src so we can find "common/..." and "pe/..." headers
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(keydot_pe PUBLIC keydot_x64 PRIVATE keydot_common)

# --- WASM Library ---
add_library(keydot_wasm
    src/wasm/wasm_scanner.cpp
)
target_include_directories(keydot_wasm
    PUBLIC
        # Add the root include dir for "keydot/wasm_scanner.h"
        ${CMAKE_CURRENT_SOURCE_DIR}/includes
    PRIVATE
        # Add src so we can find "common/..." and "wasm/..." headers
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(keydot_wasm PRIVATE keydot_common)

# --- Main Executable ---
add_executable(keydot
    src/app/main.cpp
    src/app/application.cpp
)
target_include_directories(keydot
    PUBLIC
        # Add the root include dir for "keydot/application.h"
        ${CMAKE_CURRENT_SOURCE_DIR}/includes
    PRIVATE
        # Add src so we can find "common/..." headers
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(keydot
    PRIVATE
        keydot_common
        keydot_pe
        keydot_elf
        keydot_wasm
)

# --- Compiler Flags ---
if(MSVC)
    target_compile_options(keydot PRIVATE "$<$<CONFIG:Release>:/O2>")
else()
    target_compile_options(keydot PRIVATE "$<$<CONFIG:Release>:-O3>")
endif()
# --- ELF Library ---
add_library(keydot_elf
    src/elf/elf_image.cpp
    src/elf/elf_scanner.cpp
)
target_include_directories(keydot_elf
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/includes
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(keydot_elf PUBLIC keydot_x64 PRIVATE keydot_common)

# --- Tests ---
option(KEYDOT_BUILD_TESTS "Build KeyDot's unit tests" ON)
if(KEYDOT_BUILD_TESTS)
    enable_testing()
    add_executable(keydot_tests
        tests/test_main.cpp
        tests/elf_image_tests.cpp
        tests/elf_scan_tests.cpp
    )
    target_include_directories(keydot_tests PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/includes
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )
    target_link_libraries(keydot_tests PRIVATE keydot_elf keydot_x64 keydot_common)
    add_test(NAME keydot_tests COMMAND keydot_tests)
endif()
