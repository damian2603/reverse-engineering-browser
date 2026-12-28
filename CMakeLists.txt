# Native build for the standalone C++ core, services and producers.
#
# This is the Windows build route (CMake + MSVC) and a second route on
# POSIX, where the Makefile remains the full gate. It builds what has a
# native Windows implementation today: the event/evidence/artifact core,
# local IPC (Unix-domain sockets on POSIX, named pipes on Windows), the
# event broker, the artifact receiver and their producers, and the
# recorder with its verifier, the native console helper (ring files
# are file mappings on Windows,
# granted as handles duplicated into the client process) and the
# decoder, whose zlib is fetched pinned and static on Windows, and the
# minimal WebView2 host shell (apps/windows-host), whose SDK is fetched
# pinned the same way. The Rust backend and the launcher are not part
# of it; the overlay command-server header is pinned by its standalone
# test below, the rest of the overlay transport is not built here;
# docs/development/windows-linux-build.md says exactly where that
# boundary sits.
#
#   cmake -S . -B build-windows -A x64
#   cmake --build build-windows --config Release
#   ctest --test-dir build-windows -C Release --output-on-failure
#
# The Windows launcher smoke test and the WebView2 host smoke test run
# in .github/workflows/windows.yml beside the CTest suite below.
# Design docs: docs/development/windows-js-worker-sandbox.md and
# docs/development/windows-acceptance-plan.md. The overlay IPC client
# reports exact partial-write counts (WriteNativeLocalIpc), so the probe
# client batches records on every platform.

cmake_minimum_required(VERSION 3.24)
# C is enabled for the fetched zlib below; the project itself is C++.
project(reverse-engineering-browser C CXX)

if(NOT CMAKE_CXX_STANDARD)
  set(CMAKE_CXX_STANDARD 20)
endif()
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
  # Standalone executables with no Visual C++ redistributable to install
  # beside them.
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

option(REB_BUILD_TESTS "Build the C++ tests" ON)
# The launcher refuses to start without reb-decoder.exe and the backend
# shells out to it, so the decoder is part of the Windows build, not an
# extra. It needs zlib, which a stock Windows toolchain does not ship:
# there the pinned static zlib below is fetched at configure time, so the
# executable stays standalone (no zlib DLL to package beside it, matching
# the static MSVC runtime above). POSIX keeps using the system zlib.
# -DREB_FETCH_ZLIB=OFF with CMAKE_PREFIX_PATH pointing at a zlib install
# is the offline / bring-your-own route; either way a decoder build with
# no zlib fails at configure time instead of silently dropping the tool.
option(REB_BUILD_DECODER "Build reb-decoder (needs zlib)" ON)
# The WebView2 shell is Windows-only by construction (Win32 window +
# WebView2 control). Default on there, so the Windows build and package
# always carry it; -DREB_BUILD_WINDOWS_HOST=OFF is the explicit opt-out
# for a services-only build, never a silent skip when the SDK fetch or
# the runtime boundary cannot be satisfied.
if(WIN32)
  option(REB_BUILD_WINDOWS_HOST "Build the WebView2 host shell" ON)
else()
  option(REB_BUILD_WINDOWS_HOST "Build the WebView2 host shell" OFF)
endif()
if(WIN32)
  option(REB_FETCH_ZLIB "Fetch the pinned static zlib for reb-decoder" ON)
else()
  option(REB_FETCH_ZLIB "Fetch the pinned static zlib for reb-decoder" OFF)
endif()

function(reb_compile_options target)
  if(MSVC)
    # /wd4324: the wire records and the SPSC ring are alignas(64) on
    # purpose, with explicit padding the static_asserts pin down; MSVC
    # reports that deliberate padding at /W4.
    target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8 /EHsc /wd4324)
    target_compile_definitions(${target} PRIVATE
      WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    if(REB_WARNINGS_AS_ERRORS)
      target_compile_options(${target} PRIVATE /WX)
    endif()
  else()
    target_compile_options(${target} PRIVATE
      -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow)
    if(REB_WARNINGS_AS_ERRORS)
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
endfunction()
option(REB_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)

add_library(reb_core STATIC
  src/capture/event.cpp
  src/capture/vm_dispatch.cpp
  src/capture/vm_finding.cpp
  src/evidence/artifact.cpp
  src/evidence/artifact_manifest.cpp
  src/evidence/artifact_store.cpp
  src/evidence/artifact_stream.cpp
  src/evidence/event_broker.cpp
  src/evidence/origin_trace.cpp
  src/evidence/request_signal_profile.cpp
  src/transport/local_ipc.cpp)
target_include_directories(reb_core PUBLIC include)
reb_compile_options(reb_core)
if(WIN32)
  # advapi32: token/SID and security-descriptor calls. bcrypt: the token
  # randomness BCryptGenRandom provides.
  target_link_libraries(reb_core PUBLIC advapi32 bcrypt)
else()
  find_package(Threads REQUIRED)
  target_link_libraries(reb_core PUBLIC Threads::Threads)
endif()

foreach(app reb-event-producer reb-artifact-producer)
  add_executable(${app} apps/${app}/main.cpp)
  target_link_libraries(${app} PRIVATE reb_core)
  reb_compile_options(${app})
endforeach()

add_executable(reb-event-broker services/event-broker/main.cpp)
target_link_libraries(reb-event-broker PRIVATE reb_core)
reb_compile_options(reb-event-broker)

add_executable(reb-artifact-receiver services/artifact-receiver/main.cpp)
target_link_libraries(reb-artifact-receiver PRIVATE reb_core)
reb_compile_options(reb-artifact-receiver)

# The recorder and its verifier. The ring header they share with the
# renderer is the overlay's own header, so the overlay include root is
# public: recorder.hpp and recording_ipc.hpp name its protocol header.
add_library(reb_recording STATIC
  src/recording/recorder.cpp
  src/recording/recorder_drain.cpp
  src/recording/recorder_files.cpp
  src/recording/recorder_ipc.cpp
  src/recording/recorder_platform.cpp
  src/recording/recording_format.cpp
  src/recording/recording_inputs.cpp
  src/recording/recording_verify.cpp)
target_include_directories(reb_recording PUBLIC
  include browser/integration/brave/overlay)
target_link_libraries(reb_recording PUBLIC reb_core)
reb_compile_options(reb_recording)
if(WIN32)
  # WaitOnAddress/WakeByAddressAll, which the ring header waits with.
  target_link_libraries(reb_recording PUBLIC synchronization)
endif()

add_executable(reb-recorder services/recorder/main.cpp)
target_link_libraries(reb-recorder PRIVATE reb_recording)
reb_compile_options(reb-recorder)

add_executable(reb-recording-verify apps/reb-recording-verify/main.cpp)
target_link_libraries(reb-recording-verify PRIVATE reb_recording)
reb_compile_options(reb-recording-verify)

# The native console helper: a named-pipe listener on Windows, a Unix-domain
# socket listener on POSIX, speaking the overlay's console protocol. The
# overlay's console I/O implementation is poll()-based, so POSIX links it
# and Windows carries the same contract over the local IPC transport in
# apps/native-console/main.cpp itself.
add_executable(reb-console apps/native-console/main.cpp)
if(NOT WIN32)
  target_sources(reb-console PRIVATE
    browser/integration/brave/overlay/components/reverse_engineering_browser/common/native_console_io.cc)
endif()
target_include_directories(reb-console PRIVATE browser/integration/brave/overlay)
target_link_libraries(reb-console PRIVATE reb_core)
reb_compile_options(reb-console)

if(REB_BUILD_WINDOWS_HOST)
  if(NOT WIN32)
    message(FATAL_ERROR
      "REB_BUILD_WINDOWS_HOST needs Windows (Win32 + WebView2); "
      "refusing to silently skip the shell on this platform.")
  endif()
  # Pinned by version and SHA-256, like the decoder's zlib: a changed or
  # truncated download fails the configure. The NuGet package is a zip
  # with headers and per-architecture loaders; the static loader is
  # linked in, so the release ZIP carries no WebView2Loader.dll beside
  # the shell (package_zip.py refuses one). The runtime itself is not
  # in the package: evergreen by default, fixed-version via the
  # shell's --runtime-dir (apps/windows-host/README.md).
  include(FetchContent)
  set(REB_WEBVIEW2_VERSION "1.0.2903.40")
  set(REB_WEBVIEW2_SHA256
    "ef128016dd1e51c59178c827ed5b8aa3322c57afa8675d930f8109505542ad74")
  FetchContent_Declare(reb_webview2
    URL "https://www.nuget.org/api/v2/package/Microsoft.Web.WebView2/${REB_WEBVIEW2_VERSION}"
    URL_HASH "SHA256=${REB_WEBVIEW2_SHA256}"
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  FetchContent_MakeAvailable(reb_webview2)
  if(CMAKE_GENERATOR_PLATFORM STREQUAL "ARM64" OR
     CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|arm64)$")
    set(reb_webview2_arch "arm64")
  elseif(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(reb_webview2_arch "x64")
  else()
    set(reb_webview2_arch "x86")
  endif()
  set(reb_webview2_include "${reb_webview2_SOURCE_DIR}/build/native/include")
  set(reb_webview2_loader
    "${reb_webview2_SOURCE_DIR}/build/native/${reb_webview2_arch}/WebView2LoaderStatic.lib")
  foreach(reb_webview2_required
          "${reb_webview2_include}/WebView2.h"
          "${reb_webview2_include}/WebView2EnvironmentOptions.h"
          "${reb_webview2_loader}"
          "${reb_webview2_SOURCE_DIR}/LICENSE.txt"
          "${reb_webview2_SOURCE_DIR}/NOTICE.txt")
    if(NOT EXISTS "${reb_webview2_required}")
      message(FATAL_ERROR
        "Fetched Microsoft.Web.WebView2 ${REB_WEBVIEW2_VERSION} is "
        "missing ${reb_webview2_required}; refusing to build the shell "
        "against an unexpected SDK shape.")
    endif()
  endforeach()
  add_executable(reb-windows-host WIN32 apps/windows-host/main.cpp)
  # SYSTEM: the SDK headers are Microsoft's, not held to this project's
  # /W4 /WX; the shell's own code still is.
  target_include_directories(reb-windows-host SYSTEM PRIVATE
    "${reb_webview2_include}")
  target_link_libraries(reb-windows-host PRIVATE
    "${reb_webview2_loader}" ole32 shell32 advapi32 version comdlg32)
  reb_compile_options(reb-windows-host)
  # The release ZIP must carry the WebView2 license and notice beside
  # the statically linked loader; package_zip.py refuses a services
  # directory without them. Put them next to the executable, where the
  # packaging step already looks for the zlib license.
  add_custom_command(TARGET reb-windows-host POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${reb_webview2_SOURCE_DIR}/LICENSE.txt"
      "$<TARGET_FILE_DIR:reb-windows-host>/webview2-LICENSE.txt"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${reb_webview2_SOURCE_DIR}/NOTICE.txt"
      "$<TARGET_FILE_DIR:reb-windows-host>/webview2-NOTICE.txt"
    COMMENT "Copying the WebView2 license and notice beside reb-windows-host")
endif()

if(REB_BUILD_DECODER)
  if(REB_FETCH_ZLIB)
    include(FetchContent)
    # Pinned by version and SHA-256: a changed or truncated download
    # fails the configure. The GitHub release asset is used rather than
    # zlib.net, which moves superseded releases under fossils/ and would
    # break this URL on the next zlib release. Bump both lines together.
    set(REB_ZLIB_VERSION "1.4")
    set(REB_ZLIB_SHA256
      "02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584")
    # Static only, no examples, no install rules: the decoder links zlib
    # in and the release ZIP carries no zlib DLL. These are plain
    # variables, so zlib's option() calls keep them without writing the
    # cache. CMAKE_MSVC_RUNTIME_LIBRARY above applies to the fetched
    # target too (CMP0091), keeping the runtime consistent.
    set(ZLIB_BUILD_SHARED OFF)
    set(ZLIB_BUILD_STATIC ON)
    set(ZLIB_BUILD_TESTING OFF)
    set(ZLIB_INSTALL OFF)
    FetchContent_Declare(reb_zlib
      URL "https://github.com/madler/zlib/releases/download/v${REB_ZLIB_VERSION}/zlib-${REB_ZLIB_VERSION}.tar.gz"
      URL_HASH "SHA256=${REB_ZLIB_SHA256}"
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    FetchContent_MakeAvailable(reb_zlib)
    if(TARGET ZLIB::ZLIBSTATIC)
      set(reb_zlib_target ZLIB::ZLIBSTATIC)
    elseif(TARGET zlibstatic)
      set(reb_zlib_target zlibstatic)
    else()
      message(FATAL_ERROR
        "Fetched zlib ${REB_ZLIB_VERSION} provided no static target "
        "(ZLIB::ZLIBSTATIC/zlibstatic); refusing to build reb-decoder "
        "against an unexpected zlib shape. Point CMake at a zlib with "
        "CMAKE_PREFIX_PATH and -DREB_FETCH_ZLIB=OFF instead.")
    endif()
    get_target_property(reb_zlib_type ${reb_zlib_target} TYPE)
    if(NOT reb_zlib_type STREQUAL "STATIC_LIBRARY")
      message(FATAL_ERROR
        "Fetched zlib target ${reb_zlib_target} is a ${reb_zlib_type}, "
        "not a static library; reb-decoder must not gain a zlib DLL "
        "dependency the Windows package does not carry.")
    endif()
  else()
    # Fail-closed: no system zlib, no decoder, no silent skip.
    find_package(ZLIB REQUIRED)
    set(reb_zlib_target ZLIB::ZLIB)
  endif()
  add_library(reb_decoder STATIC
    src/analysis/decoder.cpp
    src/analysis/decoder_codecs.cpp
    src/analysis/decoder_inspect.cpp
    src/analysis/decoder_json.cpp
    src/analysis/decoder_jwt.cpp
    src/analysis/decoder_sha2.cpp)
  target_include_directories(reb_decoder PUBLIC include)
  target_link_libraries(reb_decoder PUBLIC ${reb_zlib_target})
  reb_compile_options(reb_decoder)
  add_executable(reb-decoder apps/reb-decoder/main.cpp)
  target_link_libraries(reb-decoder PRIVATE reb_decoder)
  reb_compile_options(reb-decoder)
  if(REB_FETCH_ZLIB)
    # The release ZIP must carry the zlib license beside the statically
    # linked decoder; package_zip.py refuses a services directory
    # without it. Put it next to the executable so the packaging step
    # finds it in the same directory it already reads.
    add_custom_command(TARGET reb-decoder POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${reb_zlib_SOURCE_DIR}/LICENSE"
        "$<TARGET_FILE_DIR:reb-decoder>/zlib-LICENSE.txt"
      COMMENT "Copying the zlib license beside reb-decoder")
  endif()
endif()

if(REB_BUILD_TESTS)
  enable_testing()
  # The portable test suite: every test whose subject has a Windows
  # implementation or needs none. The recording transport and hardening
  # tests spawn producers and signal processes the POSIX way, so they stay
  # with the Makefile gate; the ring, verifier and recorder-IPC tests run
  # here on both platforms. Several tests read protocol fixtures relative
  # to the repository root, so they run from there.
  set(reb_tests
    artifact_test
    debugger_observation_test
    debugger_pause_wire_test
    event_broker_test
    event_test
    js_dispatch_test
    js_invocation_test
    live_wasm_wire_test
    local_ipc_test
    native_local_ipc_name_test
    native_local_ipc_server_test
    network_scope_test
    tab_link_test
    vm_dispatch_test
    websocket_test
    windows_host_url_policy_test)
  foreach(test ${reb_tests})
    add_executable(${test} tests/${test}.cpp)
    target_link_libraries(${test} PRIVATE reb_core)
    # apps/ is on the include path for windows_host_url_policy_test,
    # whose subject header lives beside the shell it guards.
    target_include_directories(${test} PRIVATE
      browser/integration/brave/overlay apps)
    reb_compile_options(${test})
    add_test(NAME ${test} COMMAND ${test}
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(${test} PROPERTIES TIMEOUT 120)
  endforeach()
  # The IPC server's out-of-line constructors/destructors (Chromium style
  # for its complex classes) live in the overlay .cc; the standalone test
  # links it directly, off a Brave checkout.
  target_sources(native_local_ipc_server_test PRIVATE
    browser/integration/brave/overlay/components/reverse_engineering_browser/common/native_local_ipc_server.cc)
  foreach(test recording_ring_test recording_verify_test recording_ipc_test
                recording_grant_wrap_test)
    add_executable(${test} tests/${test}.cpp)
    target_link_libraries(${test} PRIVATE reb_recording)
    target_include_directories(${test} PRIVATE browser/integration/brave/overlay)
    reb_compile_options(${test})
    add_test(NAME ${test} COMMAND ${test}
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(${test} PROPERTIES TIMEOUT 120)
  endforeach()
  if(REB_BUILD_DECODER)
    # Exercises the zlib-backed transforms through reb_decoder, so the
    # Windows build proves the fetched static zlib actually links and
    # round-trips, not merely that it configured.
    add_executable(decoder_test tests/decoder_test.cpp)
    target_link_libraries(decoder_test PRIVATE reb_decoder)
    reb_compile_options(decoder_test)
    add_test(NAME decoder_test COMMAND decoder_test
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(decoder_test PROPERTIES TIMEOUT 120)
  endif()
endif()
