cmake_minimum_required(VERSION 3.24)

project(reb_windows_local_ipc LANGUAGES CXX)

if(NOT WIN32)
  message(FATAL_ERROR "REB Windows local IPC must be configured with a native Windows toolchain.")
endif()
if(NOT MSVC)
  message(FATAL_ERROR "REB Windows local IPC currently requires the Visual Studio MSVC toolchain.")
endif()

enable_testing()

add_library(reb_windows_local_ipc STATIC
  local_ipc.cpp
  evidence_guard.cpp
  stop_signal.cpp
  ../../src/transport/local_ipc.cpp
)
target_include_directories(reb_windows_local_ipc
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../include"
)
target_compile_features(reb_windows_local_ipc PUBLIC cxx_std_20)
target_compile_definitions(reb_windows_local_ipc PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_compile_options(reb_windows_local_ipc PRIVATE /W4 /WX /permissive- /sdl)
target_link_libraries(reb_windows_local_ipc PUBLIC Advapi32 Bcrypt)

add_executable(reb_windows_local_ipc_test
  local_ipc_test.cpp
)
target_compile_features(reb_windows_local_ipc_test PRIVATE cxx_std_20)
target_compile_definitions(reb_windows_local_ipc_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_compile_options(reb_windows_local_ipc_test PRIVATE /W4 /WX /permissive- /sdl)
target_link_libraries(reb_windows_local_ipc_test PRIVATE reb_windows_local_ipc Advapi32 Bcrypt)

add_test(NAME reb_windows_local_ipc COMMAND reb_windows_local_ipc_test)

# Compile the production event broker against the native Windows transport and
# evidence backends. This is a compile gate only; service-level runtime tests
# remain separate acceptance criteria.
add_executable(reb_windows_event_broker
  ../../services/event-broker/main.cpp
  ../../src/capture/event.cpp
  ../../src/evidence/event_broker.cpp
  ../../src/evidence/origin_trace.cpp
  ../../src/evidence/request_signal_profile.cpp
)
target_compile_features(reb_windows_event_broker PRIVATE cxx_std_20)
target_compile_definitions(reb_windows_event_broker PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_compile_options(reb_windows_event_broker PRIVATE /W4 /WX /permissive- /sdl)
target_link_libraries(reb_windows_event_broker PRIVATE reb_windows_local_ipc Advapi32 Bcrypt)


# Compile all production artifact-store sources against the guarded Windows
# file API. Runtime service wiring is a separate acceptance gate.
add_library(reb_windows_artifact_core STATIC
  ../../src/evidence/artifact.cpp
  ../../src/evidence/artifact_manifest.cpp
  ../../src/evidence/artifact_store.cpp
  ../../src/evidence/artifact_stream.cpp
)
target_include_directories(reb_windows_artifact_core
  PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../include"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src/evidence"
)
target_compile_features(reb_windows_artifact_core PRIVATE cxx_std_20)
target_compile_definitions(reb_windows_artifact_core PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_compile_options(reb_windows_artifact_core PRIVATE /W4 /WX /permissive- /sdl)
target_link_libraries(reb_windows_artifact_core PRIVATE reb_windows_local_ipc Advapi32 Bcrypt)
target_link_libraries(reb_windows_local_ipc_test PRIVATE reb_windows_artifact_core)

# Compile the production artifact receiver against native Named Pipes and
# the guarded Windows evidence backend. Runtime service tests are separate.
add_executable(reb_windows_artifact_receiver
  ../../services/artifact-receiver/main.cpp
)
target_include_directories(reb_windows_artifact_receiver PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/../../include"
)
target_compile_features(reb_windows_artifact_receiver PRIVATE cxx_std_20)
target_compile_definitions(reb_windows_artifact_receiver PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_compile_options(reb_windows_artifact_receiver PRIVATE /W4 /WX /permissive- /sdl)
target_link_libraries(reb_windows_artifact_receiver PRIVATE reb_windows_artifact_core Advapi32 Bcrypt)


# Compile the production native Console helper against the same authenticated
# Named Pipe transport used by the event broker and artifact receiver.
add_executable(reb_windows_native_console
  ../../apps/native-console/main.cpp
)
target_include_directories(reb_windows_native_console PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/../../browser/integration/brave/overlay"
)
target_compile_features(reb_windows_native_console PRIVATE cxx_std_20)
target_compile_definitions(reb_windows_native_console PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_compile_options(reb_windows_native_console PRIVATE /W4 /WX /permissive- /sdl)
target_link_libraries(reb_windows_native_console PRIVATE reb_windows_local_ipc Advapi32 Bcrypt)
