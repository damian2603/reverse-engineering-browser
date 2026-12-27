// reb-windows-host: the minimal WebView2 shell for the Origin Trace UI
// (docs/development/windows-acceptance-plan.md, "WebView2 host scope"
// slice 2). It is a window pinned to one loopback origin, not a browser:
//
//   * the start URL comes from --url or the backend's endpoint file and
//     must be numeric loopback http with an explicit port
//     (url_policy.hpp); anything else refuses to start;
//   * navigation, frame navigation, new windows, downloads, permissions,
//     basic auth and subresources outside that origin are cancelled or
//     denied in the shell, before they can leave the machine;
//   * no host objects, no web messages, no DevTools, no remote-debugging
//     port, no extensions, no OS-account single sign-on: page content
//     has no bridge to this process at all;
//   * single instance per user-data folder; a second launch focuses the
//     running window and exits nonzero instead of opening a second UI
//     against a possibly different session;
//   * closing the window exits the process, which is how the launcher
//     learns the session should stop (run_live_session.py --webview-host
//     owns the children and drains them in its usual order).
//
// The WebView2 runtime is the evergreen one by default; --runtime-dir
// points at a fixed-version runtime folder instead. Either way a
// missing or too-old runtime is a named refusal, never a blank window.
// --check validates arguments and runtime without opening a window;
// --smoke-test opens a hidden window, loads the URL, and exits 0 only
// after a successful navigation (CI's proof the shell really runs).

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <knownfolders.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wrl.h>

#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "WebView2.h"
#include "WebView2EnvironmentOptions.h"
#include "url_policy.hpp"

namespace {

using Microsoft::WRL::ComPtr;
using reb::windows_host::IsAllowedHarDownload;
using reb::windows_host::IsAllowedNavigation;
using reb::windows_host::IsAllowedSubresource;
using reb::windows_host::LoopbackOrigin;
using reb::windows_host::ParseLoopbackUrl;

constexpr int kExitOk = 0;
constexpr int kExitRefused = 2;       // bad arguments / policy refusal
constexpr int kExitAlreadyRunning = 3;
constexpr int kExitNoRuntime = 4;
constexpr int kExitStartupFailed = 5;
constexpr int kExitProcessFailed = 6;

// The oldest runtime this shell's boundary needs (download and
// basic-auth handlers). Enforced in RuntimeVersion so --check refuses
// by name instead of passing a runtime environment creation rejects;
// Start() passes the same floor as TargetCompatibleBrowserVersion.
constexpr int kMinimumRuntimeMajor = 120;
constexpr wchar_t kMinimumRuntimeVersion[] = L"120.0.0.0";
constexpr char kRuntimeDownloadUrl[] =
    "https://developer.microsoft.com/microsoft-edge/webview2/consumer/";

constexpr wchar_t kWindowClass[] = L"RebWindowsHostWindow";
constexpr UINT_PTR kSmokeTimeoutTimer = 1;
constexpr UINT_PTR kSmokeGraceTimer = 2;
constexpr UINT kMenuSessionInfo = 1001;
constexpr UINT kMenuClose = 1002;
constexpr UINT kMenuZoomIn = 1003;
constexpr UINT kMenuZoomOut = 1004;
constexpr UINT kMenuZoomReset = 1005;
constexpr UINT kMenuRememberSize = 1006;
constexpr UINT kMenuAbout = 1007;

struct Options {
  std::wstring url;
  std::wstring endpoint_file;
  std::wstring user_data_dir;
  std::wstring runtime_dir;
  bool check = false;
  std::string runtime_version;
  double zoom = 1.0;
  int width = 1280;
  int height = 800;
  bool remember_size = true;
  bool smoke_test = false;
};

// GUI-subsystem process: stdout is a pipe or file when the launcher or CI
// runs us, and nothing at all when double-clicked. Write to the inherited
// handle when there is one; errors also reach a message box in windowed
// mode, so a refusal is never silent either way.
void PrintLine(std::string_view line, bool error = false) {
  HANDLE handle = GetStdHandle(error ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
  if (handle == nullptr || handle == INVALID_HANDLE_VALUE)
    return;
  std::string text(line);
  text += "\r\n";
  DWORD written = 0;
  WriteFile(handle, text.data(), static_cast<DWORD>(text.size()), &written,
            nullptr);
}

std::string Narrow(std::wstring_view wide) {
  if (wide.empty())
    return {};
  const int size = WideCharToMultiByte(CP_UTF8, 0, wide.data(),
                                       static_cast<int>(wide.size()),
                                       nullptr, 0, nullptr, nullptr);
  if (size <= 0)
    return {};
  std::string narrow(static_cast<std::size_t>(size), '\0');
  WideCharToMultiByte(CP_UTF8, 0, wide.data(),
                      static_cast<int>(wide.size()), narrow.data(), size,
                      nullptr, nullptr);
  return narrow;
}

std::wstring Widen(std::string_view narrow) {
  if (narrow.empty())
    return {};
  const int size = MultiByteToWideChar(CP_UTF8, 0, narrow.data(),
                                       static_cast<int>(narrow.size()),
                                       nullptr, 0);
  if (size <= 0)
    return {};
  std::wstring wide(static_cast<std::size_t>(size), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, narrow.data(),
                      static_cast<int>(narrow.size()), wide.data(), size);
  return wide;
}

std::string HResultText(HRESULT result) {
  char buffer[64];
  std::snprintf(buffer, sizeof(buffer), "0x%08lx",
                static_cast<unsigned long>(result));
  return buffer;
}

// Windowed mode only: --check and --smoke-test are scripted, and a
// message box there would hang the caller instead of refusing.
bool g_interactive = true;

void ShowError(const std::string& message) {
  PrintLine("REB_WINDOWS_HOST_FAILURE: " + message, true);
  if (g_interactive) {
    MessageBoxW(nullptr, Widen(message).c_str(), L"Origin Trace",
                MB_OK | MB_ICONERROR);
  }
}

const char* kUsage =
    "usage: reb-windows-host (--url <loopback-url> | --endpoint-file <path>)\n"
    "                        [--user-data-dir <path>] [--runtime-dir <path>]\n"
    "                        [--check | --smoke-test]\n"
    "  --url            http://127.0.0.1:<port>[/path] (numeric loopback\n"
    "                   only; the origin is pinned for the window's life)\n"
    "  --endpoint-file  backend endpoint file holding that one URL line;\n"
    "                   waited for up to 10s, as the launcher publishes it\n"
    "                   only once the backend listens\n"
    "  --user-data-dir  WebView2 profile folder (default:\n"
    "                   %LOCALAPPDATA%\\ReverseEngineeringBrowser\\WebView2)\n"
    "  --runtime-dir    fixed-version WebView2 runtime folder (default:\n"
    "                   the evergreen runtime installed with Windows/Edge)\n"
    "  --check          validate arguments and runtime, open no window\n"
    "  --smoke-test     hidden window; exit 0 after a successful load";

bool ParseOptions(int argc, wchar_t** argv, Options& options,
                  std::string& error) {
  for (int i = 1; i < argc; ++i) {
    const std::wstring arg = argv[i];
    auto value = [&](std::wstring& target) {
      if (i + 1 >= argc) {
        error = "missing value for " + Narrow(arg);
        return false;
      }
      target = argv[++i];
      return true;
    };
    if (arg == L"--url") {
      if (!value(options.url))
        return false;
    } else if (arg == L"--endpoint-file") {
      if (!value(options.endpoint_file))
        return false;
    } else if (arg == L"--user-data-dir") {
      if (!value(options.user_data_dir))
        return false;
    } else if (arg == L"--runtime-dir") {
      if (!value(options.runtime_dir))
        return false;
    } else if (arg == L"--check") {
      options.check = true;
    } else if (arg == L"--smoke-test") {
      options.smoke_test = true;
    } else if (arg == L"--help" || arg == L"-h") {
      PrintLine(kUsage);
      error.clear();
      return false;
    } else {
      error = "unknown argument: " + Narrow(arg);
      return false;
    }
  }
  if (options.check && options.smoke_test) {
    error = "--check and --smoke-test are mutually exclusive";
    return false;
  }
  if (options.url.empty() == options.endpoint_file.empty()) {
    error = "exactly one of --url and --endpoint-file is required";
    return false;
  }
  return true;
}

// The endpoint file is one URL line, published atomically by the backend
// (apps/origin-trace-backend/src/endpoint.rs). Anything else in it is a
// refusal, not something to guess around.
bool ReadEndpointFile(const std::wstring& path, std::string& url,
                      std::string& error) {
  const ULONGLONG deadline = GetTickCount64() + 10000;
  for (;;) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file != INVALID_HANDLE_VALUE) {
      char buffer[4096];
      DWORD read = 0;
      const BOOL ok =
          ReadFile(file, buffer, sizeof(buffer) - 1, &read, nullptr);
      CloseHandle(file);
      if (ok && read > 0) {
        std::string text(buffer, static_cast<std::size_t>(read));
        while (!text.empty() &&
               (text.back() == '\n' || text.back() == '\r' ||
                text.back() == ' ' || text.back() == '\t'))
          text.pop_back();
        if (text.find_first_of("\r\n") != std::string::npos) {
          error = "endpoint file holds more than one line: " + Narrow(path);
          return false;
        }
        url = text;
        return true;
      }
    }
    if (GetTickCount64() >= deadline) {
      error = "backend endpoint file did not appear within 10s: " +
              Narrow(path);
      return false;
    }
    Sleep(100);
  }
}

bool DefaultUserDataDir(std::wstring& dir, std::string& error) {
  PWSTR local_app_data = nullptr;
  const HRESULT result = SHGetKnownFolderPath(FOLDERID_LocalAppData, 0,
                                              nullptr, &local_app_data);
  if (FAILED(result) || local_app_data == nullptr) {
    error = "cannot resolve %LOCALAPPDATA% (" + HResultText(result) +
            "); pass --user-data-dir";
    return false;
  }
  dir = local_app_data;
  CoTaskMemFree(local_app_data);
  dir += L"\\ReverseEngineeringBrowser\\WebView2";
  return true;
}

// Create each missing component; an existing file where a directory
// belongs is a refusal WebView2 would otherwise report as a bare
// HRESULT from inside environment creation.
bool EnsureDirectory(const std::wstring& dir, std::string& error) {
  std::wstring current;
  std::size_t pos = 0;
  // Keep the drive/UNC prefix intact; components follow it.
  if (dir.size() > 2 && dir[1] == L':') {
    current = dir.substr(0, 2);
    pos = 2;
  }
  while (pos < dir.size()) {
    const std::size_t slash = dir.find_first_of(L"\\/", pos + 1);
    const std::wstring next =
        dir.substr(0, slash == std::wstring::npos ? dir.size() : slash);
    if (next.size() > current.size()) {
      if (!CreateDirectoryW(next.c_str(), nullptr)) {
        const DWORD last = GetLastError();
        if (last != ERROR_ALREADY_EXISTS) {
          error = "cannot create user-data directory " + Narrow(next) +
                  " (error " + std::to_string(last) + ")";
          return false;
        }
        const DWORD attributes = GetFileAttributesW(next.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES ||
            !(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
          error = "user-data path is not a directory: " + Narrow(next);
          return false;
        }
      }
      current = next;
    }
    if (slash == std::wstring::npos)
      break;
    pos = slash;
  }
  return true;
}


std::wstring SettingsPath(const std::wstring& user_data_dir) {
  return user_data_dir + L"\\host-settings.txt";
}
void LoadSettings(Options& options) {
  HANDLE file = CreateFileW(SettingsPath(options.user_data_dir).c_str(),
      GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) return;
  char buffer[1024]; DWORD read = 0;
  const BOOL ok = ReadFile(file, buffer, static_cast<DWORD>(sizeof(buffer) - 1), &read, nullptr);
  CloseHandle(file);
  if (!ok) return;
  std::string text(buffer, static_cast<std::size_t>(read));
  auto number = [&](const char* key, double fallback) {
    const std::string prefix = std::string(key) + "=";
    const std::size_t at = text.find(prefix);
    if (at == std::string::npos) return fallback;
    return std::strtod(text.c_str() + at + prefix.size(), nullptr);
  };
  options.zoom = number("zoom", 1.0);
  if (options.zoom < 0.5 || options.zoom > 3.0) options.zoom = 1.0;
  options.width = static_cast<int>(number("width", 1280));
  options.height = static_cast<int>(number("height", 800));
  if (options.width < 640 || options.width > 7680) options.width = 1280;
  if (options.height < 480 || options.height > 4320) options.height = 800;
  options.remember_size = number("remember_size", 1) != 0;
}
void SaveSettings(const Options& options) {
  char buffer[256];
  const int size = std::snprintf(buffer, sizeof(buffer),
      "zoom=%.3f\nwidth=%d\nheight=%d\nremember_size=%d\n",
      options.zoom, options.width, options.height,
      options.remember_size ? 1 : 0);
  HANDLE file = CreateFileW(SettingsPath(options.user_data_dir).c_str(),
      GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
      nullptr);
  if (file == INVALID_HANDLE_VALUE) return;
  DWORD written = 0;
  WriteFile(file, buffer, static_cast<DWORD>(size), &written, nullptr);
  CloseHandle(file);
}

bool RuntimeVersion(const Options& options, std::string& version,
                    std::string& error) {
  if (!options.runtime_dir.empty()) {
    const std::wstring exe = options.runtime_dir + L"\\msedgewebview2.exe";
    if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) {
      error = "fixed WebView2 runtime not found (no msedgewebview2.exe in " +
              Narrow(options.runtime_dir) + ")";
      return false;
    }
  }
  LPWSTR found = nullptr;
  const HRESULT result = GetAvailableCoreWebView2BrowserVersionString(
      options.runtime_dir.empty() ? nullptr : options.runtime_dir.c_str(),
      &found);
  if (FAILED(result) || found == nullptr) {
    error =
        "no usable WebView2 runtime (" + HResultText(result) +
        (options.runtime_dir.empty()
             ? "); install the Microsoft Edge WebView2 Runtime (version " +
                   std::to_string(kMinimumRuntimeMajor) +
                   " or newer) from " + kRuntimeDownloadUrl +
                   " -- the Evergreen Standalone Installer there works "
                   "offline -- or pass --runtime-dir with a fixed-version "
                   "runtime"
             : ") in " + Narrow(options.runtime_dir));
    if (found != nullptr)
      CoTaskMemFree(found);
    return false;
  }
  version = Narrow(found);
  CoTaskMemFree(found);
  const int major = std::atoi(version.c_str());
  if (major < kMinimumRuntimeMajor) {
    error = "WebView2 runtime " + version + " is too old; this shell "
            "needs version " +
            std::to_string(kMinimumRuntimeMajor) +
            " or newer (" +
            (options.runtime_dir.empty()
                 ? std::string("update it from ") + kRuntimeDownloadUrl
                 : "point --runtime-dir at a newer fixed-version runtime") +
            ")";
    return false;
  }
  return true;
}

// FNV-1a over the lowercased profile path: the single-instance mutex and
// the exclusive user-data folder agree on what "the same shell" means.
std::wstring InstanceMutexName(const std::wstring& user_data_dir) {
  std::uint64_t hash = 1469598103934665603ULL;
  for (wchar_t c : user_data_dir) {
    wchar_t lower = c;
    if (lower >= L'A' && lower <= L'Z')
      lower = static_cast<wchar_t>(lower - L'A' + L'a');
    if (lower == L'/')
      lower = L'\\';
    hash ^= static_cast<std::uint64_t>(lower);
    hash *= 1099511628211ULL;
  }
  wchar_t name[96];
  std::swprintf(name, sizeof(name) / sizeof(name[0]),
                L"Local\\ReverseEngineeringBrowser.WindowsHost.%016llx",
                static_cast<unsigned long long>(hash));
  return name;
}

class Host final
    : public Microsoft::WRL::RuntimeClass<
          Microsoft::WRL::RuntimeClassFlags<Microsoft::WRL::ClassicCom>,
          ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler,
          ICoreWebView2CreateCoreWebView2ControllerCompletedHandler,
          ICoreWebView2NavigationStartingEventHandler,
          ICoreWebView2FrameNavigationStartingEventHandler,
          ICoreWebView2NavigationCompletedEventHandler,
          ICoreWebView2NewWindowRequestedEventHandler,
          ICoreWebView2PermissionRequestedEventHandler,
          ICoreWebView2ProcessFailedEventHandler,
          ICoreWebView2WebResourceRequestedEventHandler,
          ICoreWebView2WindowCloseRequestedEventHandler,
          ICoreWebView2DownloadStartingEventHandler,
          ICoreWebView2BasicAuthenticationRequestedEventHandler> {
 public:
  Host(Options options, std::string url, LoopbackOrigin origin)
      : options_(std::move(options)),
        url_(std::move(url)),
        origin_(std::move(origin)) {}

  bool CreateHostWindow(HINSTANCE instance) {
    WNDCLASSW window_class = {};
    window_class.lpfnWndProc = &Host::WindowProc;
    window_class.hInstance = instance;
    window_class.lpszClassName = kWindowClass;
    window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    window_class.hbrBackground =
        reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    if (RegisterClassW(&window_class) == 0 &&
        GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
      return false;
    window_ = CreateWindowExW(0, kWindowClass, L"Origin Trace",
                              WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,
                              CW_USEDEFAULT, options_.width, options_.height, nullptr, nullptr,
                              instance, this);
    if (window_ != nullptr && !options_.smoke_test) AttachMenu();
    return window_ != nullptr;
  }

  void Show() {
    ShowWindow(window_, options_.smoke_test ? SW_HIDE : SW_SHOWNORMAL);
    UpdateWindow(window_);
  }


  void AttachMenu() {
    HMENU session = CreatePopupMenu();
    AppendMenuW(session, MF_STRING, kMenuSessionInfo, L"Session info...");
    AppendMenuW(session, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(session, MF_STRING, kMenuClose, L"Close session");
    HMENU settings = CreatePopupMenu();
    AppendMenuW(settings, MF_STRING, kMenuZoomIn, L"Zoom in\tCtrl++");
    AppendMenuW(settings, MF_STRING, kMenuZoomOut, L"Zoom out\tCtrl+-");
    AppendMenuW(settings, MF_STRING, kMenuZoomReset, L"Reset zoom\tCtrl+0");
    AppendMenuW(settings, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(settings, MF_STRING | (options_.remember_size ? MF_CHECKED : MF_UNCHECKED),
                kMenuRememberSize, L"Remember window size");
    HMENU help = CreatePopupMenu();
    AppendMenuW(help, MF_STRING, kMenuAbout, L"About Origin Trace");
    HMENU bar = CreateMenu();
    AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(session), L"Session");
    AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(settings), L"Settings");
    AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(help), L"Help");
    SetMenu(window_, bar);
  }
  void ApplyZoom() {
    if (controller_) controller_->put_ZoomFactor(options_.zoom);
    SaveSettings(options_);
  }
  void OnCommand(UINT id) {
    switch (id) {
      case kMenuClose: CloseWindow(); break;
      case kMenuZoomIn:
        options_.zoom = options_.zoom >= 3.0 ? 3.0 : options_.zoom * 1.1;
        ApplyZoom(); break;
      case kMenuZoomOut:
        options_.zoom = options_.zoom <= 0.5 ? 0.5 : options_.zoom / 1.1;
        ApplyZoom(); break;
      case kMenuZoomReset: options_.zoom = 1.0; ApplyZoom(); break;
      case kMenuRememberSize:
        options_.remember_size = !options_.remember_size;
        CheckMenuItem(GetMenu(window_), kMenuRememberSize,
            MF_BYCOMMAND | (options_.remember_size ? MF_CHECKED : MF_UNCHECKED));
        SaveSettings(options_); break;
      case kMenuSessionInfo: {
        const std::string text =
            "Origin: " + origin_.Serialize() + "\nURL: " + url_ +
            "\nWebView2 runtime: " + options_.runtime_version +
            "\nProfile: " + Narrow(options_.user_data_dir) +
            "\nBlocked outward attempts: " + std::to_string(blocked_) +
            "\n\nClosing this window ends the session. HAR export is "
            "available from the Traffic view; the save dialog is native "
            "and the destination is yours to choose.";
        MessageBoxW(window_, Widen(text).c_str(), L"Session", MB_OK | MB_ICONINFORMATION);
        break;
      }
      case kMenuAbout:
        MessageBoxW(window_,
            L"Origin Trace — Windows WebView2 host.\nPinned to the "
            L"backend loopback origin; no bridge from page content to "
            L"this process.",
            L"About", MB_OK | MB_ICONINFORMATION);
        break;
      default: break;
    }
  }
  int exit_code() const { return exit_code_; }

  // Environment creation is asynchronous; the completed handler chains
  // controller creation, and that handler wires the boundary and only
  // then navigates. A failure at any step is a named exit, never a
  // window that sits blank.
  HRESULT Start() {
    auto environment_options =
        Microsoft::WRL::Make<CoreWebView2EnvironmentOptions>();
    if (!environment_options)
      return E_OUTOFMEMORY;
    HRESULT result = environment_options->put_TargetCompatibleBrowserVersion(
        kMinimumRuntimeVersion);
    if (SUCCEEDED(result))
      result = environment_options->put_AllowSingleSignOnUsingOSPrimaryAccount(
          FALSE);
    if (SUCCEEDED(result))
      result = environment_options->put_ExclusiveUserDataFolderAccess(TRUE);
    if (SUCCEEDED(result))
      result = environment_options->put_AreBrowserExtensionsEnabled(FALSE);
    if (SUCCEEDED(result))
      result = environment_options->put_EnableTrackingPrevention(TRUE);
    if (SUCCEEDED(result)) {
      // No sync, no component update, no background networking, and no
      // remote-debugging port is ever added here: the UI origin is the
      // only network peer this process should have.
      result = environment_options->put_AdditionalBrowserArguments(
          L"--disable-background-networking --disable-sync "
          L"--disable-component-update --no-first-run");
    }
    if (FAILED(result))
      return result;
    return CreateCoreWebView2EnvironmentWithOptions(
        options_.runtime_dir.empty() ? nullptr
                                     : options_.runtime_dir.c_str(),
        options_.user_data_dir.c_str(), environment_options.Get(), this);
  }

  // ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler
  HRESULT STDMETHODCALLTYPE Invoke(HRESULT result,
                                   ICoreWebView2Environment* environment)
      override {
    if (FAILED(result) || environment == nullptr)
      return FailStartup("WebView2 environment creation failed (" +
                         HResultText(result) + ")");
    environment_ = environment;
    result = environment_->CreateCoreWebView2Controller(window_, this);
    if (FAILED(result))
      return FailStartup("WebView2 controller creation failed (" +
                         HResultText(result) + ")");
    return S_OK;
  }

  // ICoreWebView2CreateCoreWebView2ControllerCompletedHandler
  HRESULT STDMETHODCALLTYPE Invoke(HRESULT result,
                                   ICoreWebView2Controller* controller)
      override {
    if (FAILED(result) || controller == nullptr)
      return FailStartup("WebView2 controller creation failed (" +
                         HResultText(result) + ")");
    controller_ = controller;
    result = controller_->get_CoreWebView2(&webview_);
    if (FAILED(result) || !webview_)
      return FailStartup("WebView2 control unavailable (" +
                         HResultText(result) + ")");
    result = WireBoundary();
    if (FAILED(result))
      return FailStartup("refusing to show the UI without its full "
                         "navigation boundary (" +
                         HResultText(result) + ")");
    ResizeToWindow();
    controller_->put_ZoomFactor(options_.zoom);
    controller_->put_IsVisible(TRUE);
    result = webview_->Navigate(Widen(url_).c_str());
    if (FAILED(result))
      return FailStartup("initial navigation refused (" +
                         HResultText(result) + ")");
    if (options_.smoke_test)
      SetTimer(window_, kSmokeTimeoutTimer, 30000, nullptr);
    PrintLine("REB_WINDOWS_HOST_READY origin=" + origin_.Serialize());
    return S_OK;
  }

  // ICoreWebView2NavigationStartingEventHandler
  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2* /*sender*/,
      ICoreWebView2NavigationStartingEventArgs* args) override {
    return GuardNavigation(args);
  }

  // ICoreWebView2FrameNavigationStartingEventHandler
  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2Frame* /*sender*/,
      ICoreWebView2NavigationStartingEventArgs* args) override {
    return GuardNavigation(args);
  }

  // ICoreWebView2NavigationCompletedEventHandler
  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2* /*sender*/,
      ICoreWebView2NavigationCompletedEventArgs* args) override {
    BOOL success = FALSE;
    args->get_IsSuccess(&success);
    if (!success) {
      COREWEBVIEW2_WEB_ERROR_STATUS status =
          COREWEBVIEW2_WEB_ERROR_STATUS_UNKNOWN;
      args->get_WebErrorStatus(&status);
      PrintLine("REB_WINDOWS_HOST_NAVIGATION_FAILED status=" +
                    std::to_string(static_cast<int>(status)) +
                    " origin=" + origin_.Serialize(),
                true);
      if (options_.smoke_test) {
        exit_code_ = kExitStartupFailed;
        CloseWindow();
      }
      return S_OK;
    }
    if (options_.smoke_test && !smoke_grace_started_) {
      // Give the page a moment to attempt the subresources and frames
      // the boundary must cancel, so the smoke result can count them.
      smoke_grace_started_ = true;
      KillTimer(window_, kSmokeTimeoutTimer);
      SetTimer(window_, kSmokeGraceTimer, 2000, nullptr);
    }
    return S_OK;
  }

  // ICoreWebView2NewWindowRequestedEventHandler: no second window, no
  // hand-off to the default browser. The UI is one window by design.
  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2* /*sender*/,
      ICoreWebView2NewWindowRequestedEventArgs* args) override {
    ++blocked_;
    args->put_Handled(TRUE);
    return S_OK;
  }

  // ICoreWebView2PermissionRequestedEventHandler: the local UI needs no
  // camera, microphone, location or notification permission, ever.
  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2* /*sender*/,
      ICoreWebView2PermissionRequestedEventArgs* args) override {
    ++blocked_;
    args->put_State(COREWEBVIEW2_PERMISSION_STATE_DENY);
    return S_OK;
  }

  // ICoreWebView2ProcessFailedEventHandler: a dead renderer or browser
  // process ends the shell visibly; the launcher then stops the session
  // instead of leaving a zombie window over a live capture.
  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2* /*sender*/,
      ICoreWebView2ProcessFailedEventArgs* args) override {
    COREWEBVIEW2_PROCESS_FAILED_KIND kind =
        COREWEBVIEW2_PROCESS_FAILED_KIND_UNKNOWN_PROCESS_EXITED;
    args->get_ProcessFailedKind(&kind);
    PrintLine("REB_WINDOWS_HOST_PROCESS_FAILED kind=" +
                  std::to_string(static_cast<int>(kind)),
              true);
    if (!options_.smoke_test)
      MessageBoxW(window_,
                  L"The Origin Trace UI process failed and the window "
                  L"will close. The session stops with it; evidence "
                  L"already stored stays in the session folder.",
                  L"Origin Trace", MB_OK | MB_ICONERROR);
    exit_code_ = kExitProcessFailed;
    CloseWindow();
    return S_OK;
  }

  // ICoreWebView2WebResourceRequestedEventHandler
  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2* /*sender*/,
      ICoreWebView2WebResourceRequestedEventArgs* args) override {
    ComPtr<ICoreWebView2WebResourceRequest> request;
    if (FAILED(args->get_Request(&request)) || !request)
      return S_OK;
    LPWSTR uri = nullptr;
    if (FAILED(request->get_Uri(&uri)) || uri == nullptr)
      return S_OK;
    const std::string url = Narrow(uri);
    CoTaskMemFree(uri);
    if (IsAllowedSubresource(origin_, url))
      return S_OK;
    ++blocked_;
    PrintLine("REB_WINDOWS_HOST_BLOCKED_SUBRESOURCE url=" + url, true);
    ComPtr<ICoreWebView2WebResourceResponse> response;
    if (environment_ &&
        SUCCEEDED(environment_->CreateWebResourceResponse(
            nullptr, 403, L"Blocked by the Origin Trace shell",
            L"Content-Type: text/plain", &response)) &&
        response) {
      args->put_Response(response.Get());
    }
    return S_OK;
  }

  // ICoreWebView2WindowCloseRequestedEventHandler: window.close() from
  // the UI itself is the clean-shutdown path, same as the close button.
  HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* /*sender*/,
                                   IUnknown* /*args*/) override {
    CloseWindow();
    return S_OK;
  }

  // ICoreWebView2DownloadStartingEventHandler: downloads are a native
  // parity slice (HAR save dialogs); until then they are cancelled,
  // never silently written somewhere.
  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2* /*sender*/,
      ICoreWebView2DownloadStartingEventArgs* args) override {
    // Slice 3 HAR parity: only the backend HAR export on the pinned
    // origin may download, and only to a destination the user picks in
    // the native save dialog. Everything else stays cancelled.
    ComPtr<ICoreWebView2DownloadOperation> operation;
    LPWSTR uri = nullptr;
    bool credentials = false;
    std::string url;
    if (SUCCEEDED(args->get_DownloadOperation(&operation)) && operation &&
        SUCCEEDED(operation->get_Uri(&uri)) && uri != nullptr) {
      url = Narrow(uri);
      CoTaskMemFree(uri);
    }
    if (!IsAllowedHarDownload(origin_, url, &credentials) ||
        options_.smoke_test) {
      ++blocked_;
      args->put_Cancel(TRUE);
      args->put_Handled(TRUE);
      return S_OK;
    }
    if (credentials &&
        MessageBoxW(window_,
            L"This HAR export includes credential values. Save it only "
            L"to a location you control. Continue?",
            L"Save HAR", MB_YESNO | MB_ICONWARNING) != IDYES) {
      args->put_Cancel(TRUE);
      args->put_Handled(TRUE);
      return S_OK;
    }
    wchar_t path[MAX_PATH] = L"requests.har";
    OPENFILENAMEW dialog = {};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = window_;
    dialog.lpstrFilter = L"HAR archive (*.har)\0*.har\0All files (*.*)\0*.*\0";
    dialog.lpstrFile = path;
    dialog.nMaxFile = MAX_PATH;
    dialog.lpstrDefExt = L"har";
    dialog.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&dialog)) {
      args->put_Cancel(TRUE);
      args->put_Handled(TRUE);
      return S_OK;
    }
    args->put_ResultFilePath(path);
    args->put_Handled(TRUE);
    PrintLine("REB_WINDOWS_HOST_HAR_SAVE path=" + Narrow(path));
    return S_OK;
  }

  // ICoreWebView2BasicAuthenticationRequestedEventHandler: the backend
  // asks for no credentials; a challenge means something else answered
  // on the port, and the shell must not prompt for a password.
  HRESULT STDMETHODCALLTYPE Invoke(
      ICoreWebView2* /*sender*/,
      ICoreWebView2BasicAuthenticationRequestedEventArgs* args) override {
    ++blocked_;
    args->put_Cancel(TRUE);
    return S_OK;
  }

 private:
  template <typename Args>
  HRESULT GuardNavigation(Args* args) {
    LPWSTR uri = nullptr;
    if (FAILED(args->get_Uri(&uri)) || uri == nullptr) {
      args->put_Cancel(TRUE);
      return S_OK;
    }
    const std::string url = Narrow(uri);
    CoTaskMemFree(uri);
    if (!IsAllowedNavigation(origin_, url)) {
      ++blocked_;
      PrintLine("REB_WINDOWS_HOST_BLOCKED_NAVIGATION url=" + url, true);
      args->put_Cancel(TRUE);
    }
    return S_OK;
  }

  // Every handler and setting the boundary consists of. Any failure
  // aborts startup: a shell with half its boundary is worse than none.
  HRESULT WireBoundary() {
    ComPtr<ICoreWebView2Settings> settings;
    HRESULT result = webview_->get_Settings(&settings);
    if (FAILED(result) || !settings)
      return FAILED(result) ? result : E_FAIL;
    const struct {
      HRESULT (STDMETHODCALLTYPE ICoreWebView2Settings::*put)(BOOL);
      BOOL value;
    } toggles[] = {
        {&ICoreWebView2Settings::put_IsScriptEnabled, TRUE},
        {&ICoreWebView2Settings::put_IsWebMessageEnabled, FALSE},
        {&ICoreWebView2Settings::put_AreHostObjectsAllowed, FALSE},
        {&ICoreWebView2Settings::put_AreDevToolsEnabled, FALSE},
        {&ICoreWebView2Settings::put_IsStatusBarEnabled, FALSE},
        {&ICoreWebView2Settings::put_IsZoomControlEnabled, TRUE},
    };
    for (const auto& toggle : toggles) {
      result = (settings.Get()->*toggle.put)(toggle.value);
      if (FAILED(result))
        return result;
    }

    EventRegistrationToken token = {};
    result = webview_->add_NavigationStarting(this, &token);
    if (SUCCEEDED(result))
      result = webview_->add_FrameNavigationStarting(this, &token);
    if (SUCCEEDED(result))
      result = webview_->add_NavigationCompleted(this, &token);
    if (SUCCEEDED(result))
      result = webview_->add_NewWindowRequested(this, &token);
    if (SUCCEEDED(result))
      result = webview_->add_PermissionRequested(this, &token);
    if (SUCCEEDED(result))
      result = webview_->add_ProcessFailed(this, &token);
    if (SUCCEEDED(result))
      result = webview_->add_WindowCloseRequested(this, &token);
    if (SUCCEEDED(result)) {
      result = webview_->AddWebResourceRequestedFilter(
          L"*", COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL);
    }
    if (SUCCEEDED(result))
      result = webview_->add_WebResourceRequested(this, &token);
    if (FAILED(result))
      return result;

    ComPtr<ICoreWebView2_4> webview4;
    result = webview_.As(&webview4);
    if (FAILED(result) || !webview4)
      return FAILED(result) ? result : E_NOINTERFACE;
    result = webview4->add_DownloadStarting(this, &token);
    if (FAILED(result))
      return result;

    ComPtr<ICoreWebView2_10> webview10;
    result = webview_.As(&webview10);
    if (FAILED(result) || !webview10)
      return FAILED(result) ? result : E_NOINTERFACE;
    return webview10->add_BasicAuthenticationRequested(this, &token);
  }

  HRESULT FailStartup(const std::string& message) {
    if (!options_.smoke_test)
      ShowError(message);
    else
      PrintLine("REB_WINDOWS_HOST_FAILURE: " + message, true);
    exit_code_ = kExitStartupFailed;
    CloseWindow();
    return S_OK;
  }

  void ResizeToWindow() {
    if (!controller_ || window_ == nullptr)
      return;
    RECT bounds = {};
    GetClientRect(window_, &bounds);
    controller_->put_Bounds(bounds);
  }

  void CloseWindow() {
    if (window_ != nullptr)
      PostMessageW(window_, WM_CLOSE, 0, 0);
  }

  void OnDestroy() {
    if (options_.remember_size && window_ != nullptr) {
      RECT rect = {};
      if (GetWindowRect(window_, &rect)) {
        options_.width = rect.right - rect.left;
        options_.height = rect.bottom - rect.top;
      }
    }
    SaveSettings(options_);
    if (controller_) {
      controller_->Close();
      controller_.Reset();
    }
    webview_.Reset();
    environment_.Reset();
    window_ = nullptr;
    PostQuitMessage(exit_code_);
  }

  static LRESULT CALLBACK WindowProc(HWND window, UINT message,
                                     WPARAM w_param, LPARAM l_param) {
    Host* host = reinterpret_cast<Host*>(
        GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
      const auto* create = reinterpret_cast<CREATESTRUCTW*>(l_param);
      host = static_cast<Host*>(create->lpCreateParams);
      host->window_ = window;
      SetWindowLongPtrW(window, GWLP_USERDATA,
                        reinterpret_cast<LONG_PTR>(host));
    }
    if (host == nullptr)
      return DefWindowProcW(window, message, w_param, l_param);
    switch (message) {
      case WM_COMMAND:
        host->OnCommand(LOWORD(w_param));
        return 0;
      case WM_SIZE:
        host->ResizeToWindow();
        return 0;
      case WM_TIMER:
        if (w_param == kSmokeTimeoutTimer) {
          PrintLine("REB_WINDOWS_HOST_FAILURE: smoke navigation timed out",
                    true);
          host->exit_code_ = kExitStartupFailed;
          host->CloseWindow();
        } else if (w_param == kSmokeGraceTimer) {
          KillTimer(window, kSmokeGraceTimer);
          PrintLine("REB_WINDOWS_HOST_SMOKE_OK origin=" +
                    host->origin_.Serialize() +
                    " blocked=" + std::to_string(host->blocked_));
          host->exit_code_ = kExitOk;
          host->CloseWindow();
        }
        return 0;
      case WM_CLOSE:
        DestroyWindow(window);
        return 0;
      case WM_DESTROY:
        host->OnDestroy();
        return 0;
      default:
        return DefWindowProcW(window, message, w_param, l_param);
    }
  }

  Options options_;
  std::string url_;
  LoopbackOrigin origin_;
  HWND window_ = nullptr;
  ComPtr<ICoreWebView2Environment> environment_;
  ComPtr<ICoreWebView2Controller> controller_;
  ComPtr<ICoreWebView2> webview_;
  int exit_code_ = kExitOk;
  int blocked_ = 0;
  bool smoke_grace_started_ = false;
};

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE /*previous*/,
                    PWSTR /*command_line*/, int /*show*/) {
  int argc = 0;
  wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
  if (argv == nullptr) {
    ShowError("cannot parse the command line");
    return kExitRefused;
  }
  Options options;
  std::string error;
  const bool parsed = ParseOptions(argc, argv, options, error);
  LocalFree(argv);
  if (!parsed) {
    if (!error.empty()) {
      PrintLine("REB_WINDOWS_HOST_FAILURE: " + error, true);
      PrintLine(kUsage, true);
      return kExitRefused;
    }
    return kExitOk;  // --help already printed
  }
  g_interactive = !options.check && !options.smoke_test;

  std::string url = Narrow(options.url);
  if (!options.endpoint_file.empty() &&
      !ReadEndpointFile(options.endpoint_file, url, error)) {
    ShowError(error);
    return kExitRefused;
  }
  LoopbackOrigin origin;
  if (!ParseLoopbackUrl(url, origin, error)) {
    ShowError(error);
    return kExitRefused;
  }
  if (options.user_data_dir.empty() &&
      !DefaultUserDataDir(options.user_data_dir, error)) {
    ShowError(error);
    return kExitRefused;
  }
  LoadSettings(options);
  std::string runtime_version;
  if (!RuntimeVersion(options, runtime_version, error)) {
    ShowError(error);
    return kExitNoRuntime;
  }
  options.runtime_version = runtime_version;
  if (options.check) {
    PrintLine("REB_WINDOWS_HOST_CHECK_OK runtime=" + runtime_version +
              " runtime_mode=" +
              (options.runtime_dir.empty() ? "evergreen" : "fixed") +
              " origin=" + origin.Serialize() +
              " user_data_dir=" + Narrow(options.user_data_dir));
    return kExitOk;
  }
  if (!EnsureDirectory(options.user_data_dir, error)) {
    ShowError(error);
    return kExitRefused;
  }

  // Single instance per profile. The mutex is held for the process
  // life; the exclusive user-data folder access above is the second
  // lock, so even a shell started by other means cannot share it.
  const std::wstring mutex_name = InstanceMutexName(options.user_data_dir);
  HANDLE mutex = CreateMutexW(nullptr, TRUE, mutex_name.c_str());
  if (mutex == nullptr) {
    ShowError("cannot create the single-instance mutex (error " +
              std::to_string(GetLastError()) + ")");
    return kExitStartupFailed;
  }
  if (GetLastError() == ERROR_ALREADY_EXISTS) {
    HWND existing = FindWindowW(kWindowClass, L"Origin Trace");
    if (existing != nullptr) {
      ShowWindow(existing, SW_RESTORE);
      SetForegroundWindow(existing);
    }
    PrintLine(
        "REB_WINDOWS_HOST_ALREADY_RUNNING: an Origin Trace window is "
        "already open for this profile; close it before starting "
        "another session",
        true);
    CloseHandle(mutex);
    return kExitAlreadyRunning;
  }

  SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  if (FAILED(com)) {
    ShowError("COM initialization failed (" + HResultText(com) + ")");
    CloseHandle(mutex);
    return kExitStartupFailed;
  }

  int exit_code = kExitStartupFailed;
  {
    auto host = Microsoft::WRL::Make<Host>(options, url, origin);
    if (!host || !host->CreateHostWindow(instance)) {
      ShowError("cannot create the Origin Trace window");
    } else {
      host->Show();
      const HRESULT started = host->Start();
      if (FAILED(started)) {
        ShowError("WebView2 startup failed (" + HResultText(started) +
                  "); runtime " + runtime_version +
                  " was found but would not start");
      } else {
        MSG message = {};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
          TranslateMessage(&message);
          DispatchMessageW(&message);
        }
        exit_code = host->exit_code();
      }
    }
  }
  CoUninitialize();
  CloseHandle(mutex);
  return exit_code;
}
