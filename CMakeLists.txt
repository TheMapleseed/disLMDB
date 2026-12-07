cmake_minimum_required(VERSION 3.16)

# Single version source of truth: include/dislmdb.h (DISLMDB_VERSION_*).
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/include/dislmdb.h" DISLMDB_HEADER_TEXT)
foreach(_part MAJOR MINOR PATCH)
    string(REGEX MATCH "#define DISLMDB_VERSION_${_part} ([0-9]+)" _unused "${DISLMDB_HEADER_TEXT}")
    # Capture first: a later MATCHES in if() would overwrite CMAKE_MATCH_1.
    set(_value "${CMAKE_MATCH_1}")
    if(NOT _value MATCHES "^[0-9]+$")
        message(FATAL_ERROR "cannot parse DISLMDB_VERSION_${_part} from include/dislmdb.h")
    endif()
    set(DISLMDB_VERSION_${_part} "${_value}")
endforeach()
# Clang only: prefer clang unless a compiler was chosen explicitly (checked
# again after project()).
if(NOT DEFINED CMAKE_C_COMPILER AND NOT DEFINED ENV{CC})
    find_program(DISLMDB_CLANG NAMES clang)
    if(DISLMDB_CLANG)
        set(CMAKE_C_COMPILER "${DISLMDB_CLANG}")
    endif()
endif()
project(DisLMDB
    VERSION ${DISLMDB_VERSION_MAJOR}.${DISLMDB_VERSION_MINOR}.${DISLMDB_VERSION_PATCH}
    LANGUAGES C)

# While the ABI is 0.x the minor version is part of the soname (any 0.N bump
# may break the ABI); from 1.0 on only the major version is.
if(DISLMDB_VERSION_MAJOR EQUAL 0)
    set(DISLMDB_SOVERSION "0.${DISLMDB_VERSION_MINOR}")
else()
    set(DISLMDB_SOVERSION "${DISLMDB_VERSION_MAJOR}")
endif()

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    set(_dislmdb_top_level ON)
else()
    set(_dislmdb_top_level OFF)
endif()
option(DISLMDB_BUILD_EXAMPLES "Build the example programs" ${_dislmdb_top_level})
option(DISLMDB_BUILD_TESTS "Build and register the test suites" ${_dislmdb_top_level})
option(DISLMDB_RUN_TESTS_ON_BUILD
    "Run the whole suite as part of the default build (developer convenience)" OFF)

# Optimized by default when this is the top-level project and the user (or an
# IDE/multi-config generator) did not choose a build type.
if(_dislmdb_top_level AND NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# Static dependencies (Mbed TLS, the bundled LMDB) are linked into the shared
# library, so everything must be position independent.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Strict C23 hides POSIX/glibc declarations (usleep, strnlen, ...) on Linux.
# Every target here (library, tests, examples) needs them, as in the Makefile.
if(UNIX AND NOT APPLE)
    add_compile_definitions(_GNU_SOURCE)
endif()

# Clang only (Clang and AppleClang). GCC and others are rejected.
if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR
        "DisLMDB builds with Clang only; got ${CMAKE_C_COMPILER_ID}. "
        "Configure with -DCMAKE_C_COMPILER=clang (or CC=clang).")
endif()
set(USING_CLANG TRUE)

add_compile_options(-Wall -Wextra -Wpedantic)
if(CMAKE_BUILD_TYPE STREQUAL "Release")
    add_compile_options(-Werror)
endif()

# Scoped to DisLMDB targets only (not vendored LMDB). Apple Clang and LLVM
# Clang differ in which flags exist, and an unknown flag is an error under
# -Werror, so only the flags this compiler accepts are used.
include(CheckCCompilerFlag)
set(DISLMDB_EXTRA_WARNINGS)
foreach(_flag
        -Wno-padded
        -Wno-reserved-id-macro
        -Wno-documentation-unknown-command
        -Wno-declaration-after-statement
        -Wno-pre-c11-compat
        -Wno-c++98-compat
        -Wno-c++98-compat-pedantic
        -Wno-unsafe-buffer-usage
        -Wno-disabled-macro-expansion)
    string(MAKE_C_IDENTIFIER "DISLMDB_HAS${_flag}" _var)
    check_c_compiler_flag("${_flag}" ${_var})
    if(${_var})
        list(APPEND DISLMDB_EXTRA_WARNINGS "${_flag}")
    endif()
endforeach()

option(ENABLE_SANITIZER "Enable sanitizers for debugging" OFF)
if(ENABLE_SANITIZER)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

option(DISLMDB_USE_OPENSSL "Use OpenSSL for hash/HMAC (non-Apple hosts)" OFF)
find_package(OpenSSL QUIET)
find_package(Threads REQUIRED)

# Portable mTLS 1.3 — vendored Mbed TLS (identical on every host)
set(MBEDTLS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls)
if(NOT EXISTS ${MBEDTLS_DIR}/library/Makefile)
    message(FATAL_ERROR "Vendored Mbed TLS missing at ${MBEDTLS_DIR}")
endif()
# The vendored tree ships its generated sources but not Mbed TLS's `framework`
# submodule, so its own CMake build cannot run. Compile the same source set the
# Makefile build uses (library/*.c + the Everest and p256-m third-party code)
# into one position-independent static archive, out of tree.
file(GLOB DISLMDB_MBEDTLS_SRCS CONFIGURE_DEPENDS ${MBEDTLS_DIR}/library/*.c)
list(APPEND DISLMDB_MBEDTLS_SRCS
    ${MBEDTLS_DIR}/3rdparty/everest/library/everest.c
    ${MBEDTLS_DIR}/3rdparty/everest/library/x25519.c
    ${MBEDTLS_DIR}/3rdparty/everest/library/Hacl_Curve25519_joined.c
    ${MBEDTLS_DIR}/3rdparty/p256-m/p256-m_driver_entrypoints.c
    ${MBEDTLS_DIR}/3rdparty/p256-m/p256-m/p256-m.c)
add_library(dislmdb_mbedtls STATIC ${DISLMDB_MBEDTLS_SRCS})
set_target_properties(dislmdb_mbedtls PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    C_STANDARD 99
    C_EXTENSIONS ON)
target_include_directories(dislmdb_mbedtls
    PUBLIC  ${MBEDTLS_DIR}/include
    PRIVATE ${MBEDTLS_DIR}/library
            ${MBEDTLS_DIR}/3rdparty/everest/include
            ${MBEDTLS_DIR}/3rdparty/everest/include/everest
            ${MBEDTLS_DIR}/3rdparty/everest/include/everest/kremlib
            ${MBEDTLS_DIR}/3rdparty/p256-m
            ${MBEDTLS_DIR}/3rdparty/p256-m/p256-m)
target_compile_definitions(dislmdb_mbedtls PRIVATE _FILE_OFFSET_BITS=64)
# Third-party code: do not let our warning policy apply to it.
target_compile_options(dislmdb_mbedtls PRIVATE -w)
# Upstream Mbed TLS target names, for subprojects that link by them. Link
# dislmdb_mbedtls directly here: all three name one archive, and listing it
# more than once makes Apple ld warn about duplicate libraries.
add_library(mbedtls ALIAS dislmdb_mbedtls)
add_library(mbedx509 ALIAS dislmdb_mbedtls)
add_library(mbedcrypto ALIAS dislmdb_mbedtls)

include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/Enhanced-PBFT-mechanism
    ${CMAKE_CURRENT_SOURCE_DIR}/Enhanced-Raft-mechanism
    ${MBEDTLS_DIR}/include
)

set(LMDB_SOURCES src/mdb.c src/midl.c)
add_library(lmdb STATIC ${LMDB_SOURCES})
# Keep LMDB warnings quiet — third-party code
target_compile_options(lmdb PRIVATE -w)

set(ENHANCED_PBFT_SRCS
    Enhanced-PBFT-mechanism/epdft.c
    Enhanced-PBFT-mechanism/messaging.c
    Enhanced-PBFT-mechanism/security_manager.c
    Enhanced-PBFT-mechanism/blake3_ref.c
    Enhanced-PBFT-mechanism/time_variant_blake3.c
)

set(DISLMDB_SRCS
    src/dislmdb.c
    src/utils/dislmdb_utils.c
    src/utils/dislmdb_crypto.c
    src/utils/dislmdb_ops.c
    src/utils/dislmdb_acl.c
    src/utils/dislmdb_persist.c
    src/utils/dislmdb_shard.c
    src/utils/dislmdb_topo.c
    src/network/dislmdb_network.c
    src/network/dislmdb_mtls.c
    src/network/dislmdb_quic.c
    src/network/dislmdb_quic_tls.c
    src/network/dislmdb_iouring.c
    src/consensus/dislmdb_consensus.c
    src/consensus/pbft_adapter.c
    src/consensus/raft_adapter.c
    src/consensus/raft_wal.c
    Enhanced-Raft-mechanism/raft.c
    ${ENHANCED_PBFT_SRCS}
)

add_library(dislmdb SHARED ${DISLMDB_SRCS})
target_compile_options(dislmdb PRIVATE ${DISLMDB_EXTRA_WARNINGS})

target_link_libraries(dislmdb PRIVATE dislmdb_mbedtls)
message(STATUS "mTLS backend: vendored Mbed TLS 1.3 (portable)")

if(DISLMDB_USE_OPENSSL AND OPENSSL_FOUND)
    target_compile_definitions(dislmdb PRIVATE DISLMDB_USE_OPENSSL)
    target_include_directories(dislmdb PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(dislmdb PRIVATE OpenSSL::Crypto)
    message(STATUS "Hash/HMAC backend: OpenSSL")
elseif(APPLE)
    target_compile_definitions(dislmdb PRIVATE DISLMDB_USE_COMMONCRYPTO)
    target_link_libraries(dislmdb PRIVATE "-framework Security")
    message(STATUS "Hash/HMAC backend: CommonCrypto")
elseif(OPENSSL_FOUND)
    target_compile_definitions(dislmdb PRIVATE DISLMDB_USE_OPENSSL)
    target_include_directories(dislmdb PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(dislmdb PRIVATE OpenSSL::Crypto)
    message(STATUS "Hash/HMAC backend: OpenSSL (auto)")
else()
    message(FATAL_ERROR "No hash/HMAC backend. Install OpenSSL libcrypto or build on Apple.")
endif()

set_target_properties(dislmdb PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${DISLMDB_SOVERSION}
    PUBLIC_HEADER "include/dislmdb.h;include/dislmdb_consensus.h;include/dislmdb_network.h;include/dislmdb_errors.h;include/dislmdb_crypto.h;include/dislmdb_quic.h;include/dislmdb_iouring.h"
)
add_library(DisLMDB::dislmdb ALIAS dislmdb)

# Consumers get <dislmdb.h> and <lmdb.h> (dislmdb.h includes lmdb.h) from the
# same directory in both the build tree and the install tree.
include(GNUInstallDirs)
set(DISLMDB_INSTALL_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}/dislmdb")
target_include_directories(dislmdb INTERFACE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>"
    "$<INSTALL_INTERFACE:${DISLMDB_INSTALL_INCLUDEDIR}>")

find_package(ZLIB REQUIRED)
target_link_libraries(dislmdb
    PRIVATE lmdb
    PRIVATE Threads::Threads
    PRIVATE ZLIB::ZLIB
)

if(UNIX AND NOT APPLE)
    target_link_libraries(dislmdb PRIVATE uuid)
    # Same as the Makefile: expose POSIX/glibc declarations regardless of the
    # -std= spelling CMake picks (-std=c2x vs gnu2x).
    target_compile_definitions(dislmdb PRIVATE _GNU_SOURCE)
endif()

include(CMakePackageConfigHelpers)

install(TARGETS dislmdb
    EXPORT DisLMDBTargets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    PUBLIC_HEADER DESTINATION ${DISLMDB_INSTALL_INCLUDEDIR}
)
install(FILES src/lmdb.h DESTINATION ${DISLMDB_INSTALL_INCLUDEDIR})
install(FILES bindings/ABI.kdl LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/dislmdb)

set(DISLMDB_CMAKE_INSTALL_DIR ${CMAKE_INSTALL_LIBDIR}/cmake/DisLMDB)
install(EXPORT DisLMDBTargets
    NAMESPACE DisLMDB::
    FILE DisLMDBTargets.cmake
    DESTINATION ${DISLMDB_CMAKE_INSTALL_DIR})
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/DisLMDBConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion)
configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/DisLMDBConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/DisLMDBConfig.cmake
    INSTALL_DESTINATION ${DISLMDB_CMAKE_INSTALL_DIR})
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/DisLMDBConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/DisLMDBConfigVersion.cmake
    DESTINATION ${DISLMDB_CMAKE_INSTALL_DIR})

# pkg-config (same template the Makefile `pc` target uses)
set(PREFIX "${CMAKE_INSTALL_PREFIX}")
set(VERSION "${PROJECT_VERSION}")
file(RELATIVE_PATH LIBDIR_REL "${CMAKE_INSTALL_PREFIX}" "${CMAKE_INSTALL_FULL_LIBDIR}")
if(LIBDIR_REL STREQUAL "")
    set(LIBDIR_REL "lib")
endif()
if(APPLE)
    set(LIBS_PRIVATE "-lpthread -lz -framework Security")
else()
    set(LIBS_PRIVATE "-lpthread -lz -luuid -lcrypto")
endif()
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/dislmdb.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/dislmdb.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/dislmdb.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

if(DISLMDB_BUILD_EXAMPLES)
add_executable(basic_example examples/basic_example.c)
target_link_libraries(basic_example dislmdb)

add_executable(distributed_example examples/distributed_example.c)
target_link_libraries(distributed_example dislmdb)

add_executable(bytecode_example examples/bytecode_example.c)
target_link_libraries(bytecode_example dislmdb)
endif()

if(DISLMDB_BUILD_TESTS)
enable_testing()

add_executable(dislmdb_test tests/dislmdb_test.c)
target_link_libraries(dislmdb_test dislmdb)
add_test(NAME dislmdb_basic_test COMMAND dislmdb_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_crypto tests/unit/test_crypto.c)
target_link_libraries(test_crypto dislmdb)
add_test(NAME unit_crypto COMMAND test_crypto)

add_executable(test_tvb3
    tests/unit/test_tvb3.c
    Enhanced-PBFT-mechanism/time_variant_blake3.c
    Enhanced-PBFT-mechanism/blake3_ref.c)
target_include_directories(test_tvb3 PRIVATE Enhanced-PBFT-mechanism)
add_test(NAME unit_tvb3 COMMAND test_tvb3)

add_executable(test_ops_persist tests/integration/test_ops_persist.c)
target_link_libraries(test_ops_persist dislmdb)
add_test(NAME integration_ops_persist COMMAND test_ops_persist WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_acl tests/integration/test_acl.c)
target_link_libraries(test_acl dislmdb)
add_test(NAME integration_acl COMMAND test_acl WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_system_surface tests/integration/test_system_surface.c)
target_link_libraries(test_system_surface dislmdb)
add_test(NAME integration_system_surface COMMAND test_system_surface WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_learner tests/integration/test_raft_learner.c)
target_link_libraries(test_raft_learner dislmdb)
add_test(NAME integration_raft_learner COMMAND test_raft_learner WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_multikey_txn tests/integration/test_multikey_txn.c)
target_link_libraries(test_multikey_txn dislmdb)
add_test(NAME integration_multikey_txn COMMAND test_multikey_txn WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_index_versioned tests/integration/test_index_versioned.c)
target_link_libraries(test_index_versioned dislmdb)
add_test(NAME integration_index_versioned COMMAND test_index_versioned WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_index_query tests/integration/test_index_query.c)
target_link_libraries(test_index_query dislmdb)
add_test(NAME integration_index_query COMMAND test_index_query WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_connect_churn_quic tests/integration/test_connect_churn_quic.c)
target_link_libraries(test_connect_churn_quic dislmdb)
add_test(NAME integration_connect_churn_quic COMMAND test_connect_churn_quic WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_quic_pki_reject tests/integration/test_quic_pki_reject.c)
target_link_libraries(test_quic_pki_reject dislmdb)
add_test(NAME integration_quic_pki_reject COMMAND test_quic_pki_reject WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_geo_regions tests/integration/test_geo_regions.c)
target_link_libraries(test_geo_regions dislmdb)
add_test(NAME integration_geo_regions COMMAND test_geo_regions WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_slo_baseline tests/integration/test_slo_baseline.c)
target_link_libraries(test_slo_baseline dislmdb)
add_test(NAME integration_slo_baseline COMMAND test_slo_baseline WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_op_status tests/integration/test_op_status.c)
target_link_libraries(test_op_status dislmdb)
add_test(NAME integration_op_status COMMAND test_op_status WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_membership tests/integration/test_membership.c)
target_link_libraries(test_membership dislmdb)
add_test(NAME integration_membership COMMAND test_membership WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_shard_map tests/integration/test_shard_map.c)
target_link_libraries(test_shard_map dislmdb)
add_test(NAME integration_shard_map COMMAND test_shard_map WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_topo_modes tests/integration/test_topo_modes.c)
target_link_libraries(test_topo_modes dislmdb)
add_test(NAME integration_topo_modes COMMAND test_topo_modes WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_topo_forward tests/integration/test_topo_forward.c)
target_link_libraries(test_topo_forward dislmdb)
add_test(NAME integration_topo_forward COMMAND test_topo_forward WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_topo_plane tests/integration/test_topo_plane.c)
target_link_libraries(test_topo_plane dislmdb)
add_test(NAME integration_topo_plane COMMAND test_topo_plane WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_wal tests/integration/test_raft_wal.c)
target_link_libraries(test_raft_wal dislmdb)
add_test(NAME integration_raft_wal COMMAND test_raft_wal WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_wal_chaos tests/integration/test_raft_wal_chaos.c)
target_link_libraries(test_raft_wal_chaos dislmdb)
add_test(NAME integration_raft_wal_chaos COMMAND test_raft_wal_chaos WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_multinode tests/integration/test_multinode.c)
target_link_libraries(test_multinode dislmdb)
add_test(NAME integration_multinode COMMAND test_multinode WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_udp tests/integration/test_udp.c)
target_link_libraries(test_udp dislmdb)
add_test(NAME integration_udp COMMAND test_udp WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_mixed tests/integration/test_mixed.c)
target_link_libraries(test_mixed dislmdb)
add_test(NAME integration_mixed COMMAND test_mixed WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_transport_adapt tests/unit/test_transport_adapt.c)
target_link_libraries(test_transport_adapt dislmdb)
add_test(NAME unit_transport_adapt COMMAND test_transport_adapt)

add_executable(test_quic_substrate tests/unit/test_quic_substrate.c)
target_link_libraries(test_quic_substrate dislmdb)
add_test(NAME unit_quic_substrate COMMAND test_quic_substrate)

add_executable(test_mtls_cluster tests/integration/test_mtls_cluster.c)
target_link_libraries(test_mtls_cluster dislmdb)
add_test(NAME integration_mtls_cluster COMMAND test_mtls_cluster WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_udp tests/integration/test_raft_udp.c)
target_link_libraries(test_raft_udp dislmdb)
add_test(NAME integration_raft_udp COMMAND test_raft_udp WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_quic tests/integration/test_raft_quic.c)
target_link_libraries(test_raft_quic dislmdb)
add_test(NAME integration_raft_quic COMMAND test_raft_quic WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_tcp tests/integration/test_raft_tcp.c)
target_link_libraries(test_raft_tcp dislmdb)
add_test(NAME integration_raft_tcp COMMAND test_raft_tcp WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_both tests/integration/test_raft_both.c)
target_link_libraries(test_raft_both dislmdb)
add_test(NAME integration_raft_both COMMAND test_raft_both WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_mtls tests/integration/test_raft_mtls.c)
target_link_libraries(test_raft_mtls dislmdb)
add_test(NAME integration_raft_mtls COMMAND test_raft_mtls WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_mtls_tcp tests/integration/test_raft_mtls_tcp.c)
target_link_libraries(test_raft_mtls_tcp dislmdb)
add_test(NAME integration_raft_mtls_tcp COMMAND test_raft_mtls_tcp WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_fault tests/integration/test_raft_fault.c)
target_link_libraries(test_raft_fault dislmdb)
add_test(NAME integration_raft_fault COMMAND test_raft_fault WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_leader_kill tests/integration/test_raft_leader_kill.c)
target_link_libraries(test_raft_leader_kill dislmdb)
add_test(NAME integration_raft_leader_kill COMMAND test_raft_leader_kill WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_stage tests/integration/test_raft_stage.c)
target_link_libraries(test_raft_stage dislmdb)
add_test(NAME integration_raft_stage COMMAND test_raft_stage WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_membership_it tests/integration/test_raft_membership.c)
target_link_libraries(test_raft_membership_it dislmdb)
add_test(NAME integration_raft_membership COMMAND test_raft_membership_it WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft_leave tests/integration/test_raft_leave.c)
target_link_libraries(test_raft_leave dislmdb)
add_test(NAME integration_raft_leave COMMAND test_raft_leave WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_pbft_viewchange tests/integration/test_pbft_viewchange.c)
target_link_libraries(test_pbft_viewchange dislmdb)
add_test(NAME integration_pbft_viewchange COMMAND test_pbft_viewchange WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_fault_tolerance tests/integration/test_fault_tolerance.c)
target_link_libraries(test_fault_tolerance dislmdb)
add_test(NAME integration_fault_tolerance COMMAND test_fault_tolerance WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(test_raft tests/unit/test_raft.c Enhanced-Raft-mechanism/raft.c)
target_include_directories(test_raft PRIVATE Enhanced-Raft-mechanism)
target_link_libraries(test_raft PRIVATE Threads::Threads)
add_test(NAME unit_raft COMMAND test_raft)

add_executable(test_raft_membership tests/unit/test_raft_membership.c Enhanced-Raft-mechanism/raft.c)
target_include_directories(test_raft_membership PRIVATE Enhanced-Raft-mechanism)
target_link_libraries(test_raft_membership PRIVATE Threads::Threads)
add_test(NAME unit_raft_membership COMMAND test_raft_membership)

add_executable(test_mtls tests/unit/test_mtls.c src/network/dislmdb_mtls.c)
target_include_directories(test_mtls PRIVATE ${MBEDTLS_DIR}/include src/network)
target_link_libraries(test_mtls PRIVATE dislmdb_mbedtls Threads::Threads)
add_test(NAME unit_mtls COMMAND test_mtls WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(e2e_runner tests/e2e/e2e_runner.c)
target_link_libraries(e2e_runner dislmdb)

add_test(
    NAME e2e_golden
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/run_e2e.sh $<TARGET_FILE:e2e_runner>
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
)

# Run the full suite as part of the default build (`cmake --build` / `make`)
add_custom_target(check
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
    DEPENDS dislmdb_test test_crypto test_tvb3 test_raft test_raft_membership
            test_mtls test_transport_adapt test_quic_substrate
            test_ops_persist test_acl test_system_surface test_op_status
            test_membership test_shard_map test_topo_modes
            test_topo_forward test_topo_plane test_raft_wal test_raft_wal_chaos
            test_multinode test_udp test_mixed
            test_mtls_cluster test_raft_udp test_raft_quic test_raft_tcp
            test_raft_learner test_multikey_txn test_index_versioned
            test_index_query test_connect_churn_quic test_quic_pki_reject
            test_geo_regions test_slo_baseline test_raft_both
            test_raft_mtls test_raft_mtls_tcp test_raft_fault test_raft_leader_kill test_raft_stage
            test_raft_membership_it test_raft_leave test_pbft_viewchange
            test_fault_tolerance e2e_runner
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    COMMENT "Running DisLMDB unit, integration, and e2e suites"
)
if(DISLMDB_RUN_TESTS_ON_BUILD)
    add_custom_target(build_and_test ALL DEPENDS check)
endif()
endif() # DISLMDB_BUILD_TESTS

find_package(Doxygen)
if(DOXYGEN_FOUND AND EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/Doxyfile.in)
    set(DOXYGEN_CONFIG_FILE ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile)
    set(DOXYGEN_OUTPUT_DIR ${CMAKE_CURRENT_BINARY_DIR}/doxygen)
    configure_file(${CMAKE_CURRENT_SOURCE_DIR}/Doxyfile.in ${DOXYGEN_CONFIG_FILE} @ONLY)
    add_custom_target(docs
        ${DOXYGEN_EXECUTABLE} ${DOXYGEN_CONFIG_FILE}
        WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
        COMMENT "Generating API documentation with Doxygen"
        VERBATIM
    )
endif()

message(STATUS "DisLMDB version: ${PROJECT_VERSION}")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "C Compiler: ${CMAKE_C_COMPILER}")
