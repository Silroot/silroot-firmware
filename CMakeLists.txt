# Silroot firmware — top-level build.
#
# This file builds the HOST target: the portable core, the transport, the host
# (software) port, the native CLI, and the test suite (conformance + units).
#
#   cmake -S . -B build && cmake --build build && ctest --test-dir build
#
# The ESP32-S3 DEVICE target is a separate ESP-IDF project under
# ports/esp32s3 (built with `idf.py build`); it reuses the same core/ and
# transport/ sources. See README.md.
cmake_minimum_required(VERSION 3.16)
project(silroot_firmware C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(SILROOT_SANITIZE "Build tests with Address/UB sanitizers" ON)

# --- Locate the spec repo (source of truth for the conformance vectors) ------
# Mirrors the silroot-sdk pattern: spec is checked out as a sibling.
if(NOT DEFINED SILROOT_SPEC_DIR)
    foreach(cand
            "${CMAKE_SOURCE_DIR}/../silroot-spec"
            "${CMAKE_SOURCE_DIR}/../Silroot-Spec")
        if(EXISTS "${cand}/vectors")
            set(SILROOT_SPEC_DIR "${cand}")
            break()
        endif()
    endforeach()
endif()
if(SILROOT_SPEC_DIR)
    get_filename_component(SILROOT_SPEC_DIR "${SILROOT_SPEC_DIR}" ABSOLUTE)
    set(SILROOT_VECTORS_DIR "${SILROOT_SPEC_DIR}/vectors")
    message(STATUS "Silroot spec vectors: ${SILROOT_VECTORS_DIR}")
else()
    message(WARNING "silroot-spec not found as a sibling; conformance test will need a path argument")
    set(SILROOT_VECTORS_DIR "")
endif()

# --- Portable core + transport + host port (one static library) --------------
add_library(silroot STATIC
    core/sha256.c
    core/digest.c
    core/canonical.c
    core/messages.c
    core/policy.c
    core/ecdsa.c
    core/escalation.c
    core/module.c
    core/vendor/micro-ecc/uECC.c
    transport/hid_parser.c
    # Host port (software SE + mock clock). NOT for production.
    ports/host/se_software.c
    ports/host/rtc_mock.c
)
target_include_directories(silroot PUBLIC core transport ports/host)
target_compile_options(silroot PRIVATE -Wall -Wextra)
# Vendored micro-ecc: don't fail our -Werror-ish builds on its warnings.
set_source_files_properties(core/vendor/micro-ecc/uECC.c PROPERTIES COMPILE_OPTIONS "-w")

# --- Native CLI --------------------------------------------------------------
add_executable(silroot_native ports/host/main_native.c)
target_link_libraries(silroot_native PRIVATE silroot)

# --- Tests -------------------------------------------------------------------
enable_testing()
add_subdirectory(tests)
