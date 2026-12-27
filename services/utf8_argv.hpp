#pragma once
// UTF-8 argv for the standalone services.
//
// The Windows CRT hands main() arguments in the ANSI codepage, so a
// session folder outside it arrives mangled and every path built from it
// is wrong. Read the command line wide and convert to UTF-8, the
// encoding the rest of the services already speak (evidence_guard's
// Utf8ToWide tries UTF-8 first); a conversion failure refuses to start
// rather than guess at a path. On POSIX argv already carries the bytes
// the launcher passed, so it passes through unchanged.
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#endif

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace reb::services {

struct Utf8Argv final {
  int argc = 0;
  char** argv = nullptr;
  std::vector<std::string> storage;
  std::vector<char*> pointers;

  // False only on Windows, when the wide command line cannot be read or
  // converted; the caller refuses to start.
  bool Load(const int plain_argc, char* plain_argv[]) {
#if defined(_WIN32)
    static_cast<void>(plain_argc);
    static_cast<void>(plain_argv);
    int count = 0;
    LPWSTR* const wide = CommandLineToArgvW(GetCommandLineW(), &count);
    if (wide == nullptr || count <= 0) {
      if (wide != nullptr) {
        LocalFree(wide);
      }
      return false;
    }
    storage.reserve(static_cast<std::size_t>(count));
    for (int index = 0; index < count; ++index) {
      const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                           wide[index], -1, nullptr, 0,
                                           nullptr, nullptr);
      if (size <= 1 && wide[index][0] != L'\0') {
        LocalFree(wide);
        return false;
      }
      std::string utf8(size > 1 ? static_cast<std::size_t>(size - 1) : 0, '\0');
      if (size > 1 &&
          WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide[index], -1,
                              utf8.data(), size, nullptr, nullptr) != size) {
        LocalFree(wide);
        return false;
      }
      storage.push_back(std::move(utf8));
    }
    LocalFree(wide);
    pointers.reserve(storage.size());
    for (std::string& argument : storage) {
      pointers.push_back(argument.data());
    }
    argc = count;
    argv = pointers.data();
    return true;
#else
    argc = plain_argc;
    argv = plain_argv;
    return true;
#endif
  }
};

}  // namespace reb::services
