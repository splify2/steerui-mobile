cmake_minimum_required(VERSION 3.22)
project(steerui C)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()
set(CMAKE_C_STANDARD 11)
get_filename_component(STEER "${CMAKE_CURRENT_LIST_DIR}/../../../../steer" ABSOLUTE)
# Soong's inventory supplies the core and its include directories.
# Android.bp upstream keeps an old STEER_VERSION; the release VERSION file is authoritative.
file(STRINGS "${STEER}/VERSION" MOBILE_STEER_VERSION LIMIT_COUNT 1)
string(STRIP "${MOBILE_STEER_VERSION}" MOBILE_STEER_VERSION)
if(NOT MOBILE_STEER_VERSION MATCHES "^[0-9]+[.][0-9]+[.][0-9]+")
    message(FATAL_ERROR "Missing core version in steer/VERSION")
endif()
set(SOURCES)
set(INCLUDES "${CMAKE_CURRENT_LIST_DIR}" "${STEER}/src/proto/proxy" "${STEER}/src/proto/quic")
file(STRINGS "${STEER}/Android.bp" BP_LINES REGEX "^[ ]*\"src/.*[.]c\"")
foreach(LINE IN LISTS BP_LINES)
    string(REGEX MATCH "src/[^\"]+[.]c" SOURCE "${LINE}")
    if(SOURCE AND NOT SOURCE MATCHES "^src/(client|daemon)/main[.]c$")
        list(APPEND SOURCES "${STEER}/${SOURCE}")
        get_filename_component(DIR "${STEER}/${SOURCE}" DIRECTORY)
        list(APPEND INCLUDES "${DIR}")
    endif()
endforeach()
list(REMOVE_DUPLICATES SOURCES)
list(REMOVE_DUPLICATES INCLUDES)
foreach(F pxwire pxsub pxdial pxtrojan pxss pxsocks pxhttp pxvmess)
    list(APPEND SOURCES "${STEER}/src/proto/proxy/${F}.c")
endforeach()

list(APPEND INCLUDES "${STEER}/src/proto/hysteria2")
foreach(F hy2wire hy2sub hy2dial)
    list(APPEND SOURCES "${STEER}/src/proto/hysteria2/${F}.c")
endforeach()
find_package(Threads REQUIRED)
include(FetchContent)
set(wolfssl_archive "https://github.com/wolfSSL/wolfssl/archive/refs/tags/v5.9.4-stable.tar.gz")
set(ngtcp2_archive "https://github.com/ngtcp2/ngtcp2/releases/download/v1.25.0/ngtcp2-1.25.0.tar.xz")
if(DEFINED STEER_ARCHIVES)
    set(wolfssl_archive "${STEER_ARCHIVES}/v5.9.4-stable.tar.gz")
    set(ngtcp2_archive "${STEER_ARCHIVES}/ngtcp2-1.25.0.tar.xz")
    if(NOT EXISTS "${wolfssl_archive}" OR NOT EXISTS "${ngtcp2_archive}")
        message(FATAL_ERROR "Frozen native source archives missing; no network fallback")
    endif()
endif()
FetchContent_Declare(wolfssl
    URL "${wolfssl_archive}"
    URL_HASH SHA256=7256bfc89b183a75183806c7debfa203443873b0b4a562e1b80d68e01b45ac57)
FetchContent_GetProperties(wolfssl)
if(NOT wolfssl_POPULATED)
    FetchContent_Populate(wolfssl)
endif()
if(WIN32 OR CMAKE_HOST_WIN32)
    find_package(Git REQUIRED)
    get_filename_component(GIT_BIN "${GIT_EXECUTABLE}" DIRECTORY)
endif()
find_program(STEER_PATCH patch HINTS "${GIT_BIN}/../usr/bin" REQUIRED NO_CMAKE_FIND_ROOT_PATH)
FetchContent_Declare(ngtcp2
    URL "${ngtcp2_archive}"
    URL_HASH SHA256=2a34d2484ba17847a5d11965704e9dd0fac4c6d8efc75ffe1ec7de66d8c6b6fb
    PATCH_COMMAND "${STEER_PATCH}" -l -p1 -i "${STEER}/build/ngtcp2/patches/0001-brutal-congestion-control.patch"
    COMMAND "${STEER_PATCH}" -l -p1 -i "${STEER}/build/ngtcp2/patches/0002-set-cc-brutal.patch"
    COMMAND "${STEER_PATCH}" -l -p1 -i "${STEER}/build/ngtcp2/patches/0003-v1-only-version-information.patch"
    COMMAND "${STEER_PATCH}" -l -p1 -i "${STEER}/build/ngtcp2/patches/0004-packet-observer.patch")
FetchContent_GetProperties(ngtcp2)
if(NOT ngtcp2_POPULATED)
    FetchContent_Populate(ngtcp2)
endif()
file(GLOB NG_FILES "${ngtcp2_SOURCE_DIR}/lib/*.c")
add_library(ngtcp2_android STATIC ${NG_FILES} "${ngtcp2_SOURCE_DIR}/crypto/shared.c" "${ngtcp2_SOURCE_DIR}/crypto/wolfssl/wolfssl.c")
set(NG_INCLUDES "${STEER}/build/ngtcp2" "${STEER}/build/ngtcp2/include" "${ngtcp2_SOURCE_DIR}/lib"
    "${ngtcp2_SOURCE_DIR}/lib/includes" "${ngtcp2_SOURCE_DIR}/crypto" "${ngtcp2_SOURCE_DIR}/crypto/includes")
target_include_directories(ngtcp2_android PRIVATE ${NG_INCLUDES} "${STEER}/build/wolfssl" "${wolfssl_SOURCE_DIR}")
target_compile_definitions(ngtcp2_android PRIVATE HAVE_CONFIG_H NGTCP2_STATICLIB WOLFSSL_USER_SETTINGS HAVE_ARGON2)
target_compile_options(ngtcp2_android PRIVATE -O2 -ffunction-sections -fdata-sections -fvisibility=hidden)

file(STRINGS "${STEER}/build/wolfssl/Android.bp" WOLF_LINES REGEX "^[ ]*\".*[.]c\"")
foreach(LINE IN LISTS WOLF_LINES)
    string(REGEX MATCH "[^\"]+[.]c" SOURCE "${LINE}")
    list(APPEND WOLF_FILES "${wolfssl_SOURCE_DIR}/${SOURCE}")
endforeach()
# xsinvite looks up argon2id_hash_raw dynamically. Use the same frozen
# wolfCrypt on both ABIs and on the host, including machines without libargon2.
list(APPEND WOLF_FILES "${wolfssl_SOURCE_DIR}/wolfcrypt/src/argon2.c"
    "${wolfssl_SOURCE_DIR}/wolfcrypt/src/blake2b.c")
set(XS "${STEER}/src/proto/xsteer")
set_source_files_properties("${XS}/xsinvite.c" PROPERTIES
    COMPILE_DEFINITIONS "dlopen=pin_open;dlsym=pin_symbol;dlclose=pin_close")
# Only the two file-based provisioning entry points need a RAM output stream.
set_source_files_properties("${XS}/xsbootstrap.c" "${XS}/xsservice.c" PROPERTIES
    COMPILE_OPTIONS "-include;${CMAKE_CURRENT_LIST_DIR}/xs_io.h")
# These units include the archived sources to access worker-owned state.
list(REMOVE_ITEM SOURCES "${STEER}/src/proto/transport/trxmux.c" "${XS}/xsclient.c")
add_library(steerui SHARED trace.c xmux_mobile.c hy_mobile.c xs_mobile.c pin.c ip_frag.c
    amnezia_mobile.c xs_profile.c xs_router.c xs_run.c bridge.c router.c policy.c endpoint.c probe.c
    ${SOURCES} ${WOLF_FILES})
target_include_directories(steerui PRIVATE ${INCLUDES} "${STEER}/build/wolfssl" "${wolfssl_SOURCE_DIR}" ${NG_INCLUDES})
target_compile_definitions(steerui PRIVATE HAVE_CONFIG_H NGTCP2_STATICLIB WOLFSSL_USER_SETTINGS HAVE_ARGON2
    STEER_DEFAULT_PLATFORM=android STEER_XS_QUIC STEER_VERSION="${MOBILE_STEER_VERSION}")
target_compile_options(steerui PRIVATE -O2 -ffunction-sections -fdata-sections -fvisibility=hidden)
target_link_options(steerui PRIVATE -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,--no-undefined)
target_link_libraries(steerui PRIVATE ngtcp2_android Threads::Threads dl m)
if(ANDROID)
    target_link_libraries(steerui PRIVATE log)
else()
    find_package(JNI REQUIRED COMPONENTS JVM)
    target_include_directories(steerui PRIVATE ${JNI_INCLUDE_DIRS})
    set_target_properties(ngtcp2_android PROPERTIES POSITION_INDEPENDENT_CODE ON)
endif()


# hy2conn normally publishes to the current TUN worker. An isolated HTTPS
# probe has its own poll loop and a single session on its own thread.
foreach(callback stack_loop_watch stack_sess_ready stack_sess_rx stack_sess_room)
    target_link_options(steerui PRIVATE "-Wl,--wrap=${callback}")
endforeach()

foreach(callback tun_read_packet tun_write_ip tun_write_ctl tls13_handshake_auth getaddrinfo tr_dial)
    target_link_options(steerui PRIVATE "-Wl,--wrap=${callback}")
endforeach()
if(STEER_HOST_TESTS AND NOT ANDROID)
    target_compile_definitions(steerui PRIVATE STEER_HOST_TESTS)
    find_package(OpenSSL REQUIRED)
    target_link_libraries(steerui PRIVATE OpenSSL::SSL)
    target_sources(steerui PRIVATE "${STEER}/../tests/idle.c" "${STEER}/../tests/fixture.c" "${STEER}/../tests/tls_peer.c")
    target_link_options(steerui PRIVATE -Wl,--wrap=setsockopt -Wl,--wrap=tls_cert_roots)
    target_link_options(steerui PRIVATE -Wl,--wrap=tr_dial_udp -Wl,--wrap=send -Wl,--wrap=recv)
    target_sources(steerui PRIVATE "${STEER}/../tests/xs_fixture.c" "${STEER}/../tests/awg_fixture.c")
    # Let the test peer drain a real full socket exactly at the first wait.
    set_source_files_properties(ip_frag.c PROPERTIES COMPILE_DEFINITIONS "write=xs_test_write")
    set_source_files_properties("${STEER}/src/proto/awg/awgfd.c" PROPERTIES
        COMPILE_OPTIONS "-include;${STEER}/../tests/awg_sockets.h")
    foreach(callback clock_gettime http_get_prepared socket connect getsockopt xs_quic_profile xs_quic_dial xs_tcp_profile xs_session_start xs_session_stop
                     xs_session_send xs_session_recv xp_dial xp_probe)
        target_link_options(steerui PRIVATE "-Wl,--wrap=${callback}")
    endforeach()
    target_compile_options(steerui PRIVATE -UNDEBUG)
endif()
