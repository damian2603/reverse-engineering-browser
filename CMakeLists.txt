# Native build for the standalone C++ core, services and producers.
#
# This is the Windows build route (CMake + MSVC) and a second route on
# POSIX, where the Makefile remains the full gate. It builds what has a
# native Windows implementation today: the event/evidence/artifact core,
# local IPC (Unix-domain sockets on POSIX, named pipes on Windows), the
# event broker, the artifact receiver and their producers, and the
# recorder with its verifier and the native console helper (ring files
# are file mappings on Windows,
# granted as handles duplicated into the client process). The Rust
# backend, the Origin Trace host, the launcher and the Brave overlay
# transport are not part of it yet;
# docs/development/windows-linux-build.md says exactly where that
# boundary sits.
#
#   cmake -S . -B build-windows -A x64
#   cmake --build build-windows --config Release
#   ctest --test-dir build-windows -C Release --output-on-failure

cmake_minimum_required(VERSION 3.24)
project(reverse-engineering-browser CXX)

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
if(WIN32)
  # The decoder needs zlib, which a stock Windows toolchain does not ship.
  # Point CMake at a zlib (CMAKE_PREFIX_PATH) and turn this on to build it.
  option(REB_BUILD_DECODER "Build reb-decoder (needs zlib)" OFF)
else()
  option(REB_BUILD_DECODER "Build reb-decoder (needs zlib)" ON)
endif()

option(REB_MSVC_DIAGNOSTIC "Temporary MSVC build diagnostic" ON)
if(MSVC AND REB_MSVC_DIAGNOSTIC)
  # Temporary diagnostic: the automation maintaining this branch cannot
  # read Actions job logs, so surface cl.exe/link.exe and nested
  # CMake/MSBuild output as annotations. It runs at configure time so
  # its workflow commands reach the step output unprefixed. The nested
  # configure passes REB_MSVC_DIAGNOSTIC=OFF so it cannot recurse. This
  # comes out once the windows-latest build is green again; do not
  # remove it on a compile-only pass, the build step must go green.
  # Kept until build, ctest and e2e are all green on windows-latest;
  # the diagnostic now also runs nested ctest/e2e; summaries are
  # ::notice:: and ::error:: is budgeted for failures only, under
  # GitHub's 10-annotations-per-type-per-step cap. The script is
  # ruff-clean (no ambiguous single-letter names) so Linux lint passes.
  find_program(REB_DIAGNOSTIC_PYTHON NAMES python python3 py)
  if(REB_DIAGNOSTIC_PYTHON)
    execute_process(
      COMMAND ${REB_DIAGNOSTIC_PYTHON}
              ${CMAKE_CURRENT_SOURCE_DIR}/tools/windows-msvc-diagnostic.py
              ${CMAKE_COMMAND}
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  endif()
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

if(REB_BUILD_DECODER)
  find_package(ZLIB REQUIRED)
  add_library(reb_decoder STATIC
    src/analysis/decoder.cpp
    src/analysis/decoder_codecs.cpp
    src/analysis/decoder_inspect.cpp
    src/analysis/decoder_json.cpp
    src/analysis/decoder_jwt.cpp
    src/analysis/decoder_sha2.cpp)
  target_include_directories(reb_decoder PUBLIC include)
  target_link_libraries(reb_decoder PUBLIC ZLIB::ZLIB)
  reb_compile_options(reb_decoder)
  add_executable(reb-decoder apps/reb-decoder/main.cpp)
  target_link_libraries(reb-decoder PRIVATE reb_decoder)
  reb_compile_options(reb-decoder)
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
    local_ipc_test
    network_scope_test
    tab_link_test
    vm_dispatch_test
    websocket_test)
  foreach(test ${reb_tests})
    add_executable(${test} tests/${test}.cpp)
    target_link_libraries(${test} PRIVATE reb_core)
    target_include_directories(${test} PRIVATE browser/integration/brave/overlay)
    reb_compile_options(${test})
    add_test(NAME ${test} COMMAND ${test}
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(${test} PROPERTIES TIMEOUT 120)
  endforeach()
  foreach(test recording_ring_test recording_verify_test recording_ipc_test)
    add_executable(${test} tests/${test}.cpp)
    target_link_libraries(${test} PRIVATE reb_recording)
    reb_compile_options(${test})
    add_test(NAME ${test} COMMAND ${test}
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(${test} PROPERTIES TIMEOUT 120)
  endforeach()
endif()
