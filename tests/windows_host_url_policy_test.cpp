// The WebView2 shell's navigation boundary (apps/windows-host): the UI
// origin is pinned to one numeric loopback host and port, and every
// navigation or subresource outside it is refused. These cases are the
// negative controls for that boundary; the shell itself is Windows-only,
// this policy is not.

#include <iostream>
#include <string>
#include <string_view>

#include "windows-host/url_policy.hpp"

namespace {

int failures = 0;

void Check(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL " << message << '\n';
    ++failures;
  }
}

using reb::windows_host::IsAllowedNavigation;
using reb::windows_host::IsAllowedHarDownload;
using reb::windows_host::IsAllowedSubresource;
using reb::windows_host::LoopbackOrigin;
using reb::windows_host::ParseLoopbackUrl;

}  // namespace

int main() {
  LoopbackOrigin origin;
  std::string error;
  Check(ParseLoopbackUrl("http://127.0.0.1:8123", origin, error),
        "backend endpoint URL parses");
  Check(origin.host == "127.0.0.1" && origin.port == 8123, "origin pinned");
  Check(origin.Serialize() == "http://127.0.0.1:8123", "origin serializes");
  Check(ParseLoopbackUrl("http://127.0.0.1:8123/ui?session=1", origin, error),
        "path and query are the backend's routing");
  Check(ParseLoopbackUrl("http://[::1]:8123/", origin, error),
        "IPv6 loopback parses");
  Check(origin.Serialize() == "http://[::1]:8123", "IPv6 origin serializes");
  Check(ParseLoopbackUrl("http://127.0.0.2:8123", origin, error),
        "the whole 127/8 range is loopback");

  // Reset to the origin the navigation cases pin against.
  Check(ParseLoopbackUrl("http://127.0.0.1:8123", origin, error),
        "origin reset");

  const std::string_view refused_starts[] = {
      "https://127.0.0.1:8123",       // backend speaks http; no cert path
      "http://localhost:8123",        // a name, however friendly
      "http://127.0.0.1",             // port must be explicit
      "http://127.0.0.1:0",
      "http://127.0.0.1:65536",
      "http://127.0.0.1:08123",       // no leading-zero spellings
      "http://0127.0.0.1:8123",
      "http://127.1:8123",            // shorthand forms refused
      "http://2130706433:8123",       // integer form refused
      "http://0x7f000001:8123",       // hex form refused
      "http://127.0.0.1.:8123",
      "http://user@127.0.0.1:8123",   // userinfo
      "http://127.0.0.1:8123/#frag",  // fragment
      "http://127.0.0.1:8123\\@evil.example",
      "http://[0:0:0:0:0:0:0:1]:8123",  // only "::1" is accepted
      "http://[::ffff:127.0.0.1]:8123",
      "http://192.168.1.10:8123",
      "http://example.com:8123",
      "file:///etc/passwd",
      "about:blank",
      "",
      " http://127.0.0.1:8123",
      "http://127.0.0.1:8123 ",
  };
  for (std::string_view url : refused_starts) {
    LoopbackOrigin candidate;
    std::string refusal;
    Check(!ParseLoopbackUrl(url, candidate, refusal) && !refusal.empty(),
          std::string("start URL refused: ") + std::string(url));
  }

  Check(IsAllowedNavigation(origin, "http://127.0.0.1:8123/"),
        "same origin navigates");
  Check(IsAllowedNavigation(origin, "http://127.0.0.1:8123/session/1?x=2"),
        "same origin deep link navigates");
  Check(IsAllowedNavigation(origin, "about:blank"),
        "the control's initial document is allowed");
  const std::string_view refused_navigations[] = {
      "http://127.0.0.1:9999/",  // another local service is not the UI
      "http://127.0.0.2:8123/",  // another loopback address neither
      "http://[::1]:8123/",
      "https://127.0.0.1:8123/",
      "https://example.com/",
      "http://example.com/",
      "file:///C:/Windows/win.ini",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "blob:http://127.0.0.1:8123/1234",
      "about:config",
      "chrome://settings",
      "ms-edge:https://example.com/",
  };
  for (std::string_view url : refused_navigations) {
    Check(!IsAllowedNavigation(origin, url),
          std::string("navigation refused: ") + std::string(url));
  }

  Check(IsAllowedSubresource(origin, "http://127.0.0.1:8123/app.js"),
        "same-origin subresource loads");
  Check(IsAllowedSubresource(origin, "ws://127.0.0.1:8123/live"),
        "same-origin websocket stays on the pinned port");
  Check(IsAllowedSubresource(origin, "data:image/png;base64,iVBORw0KGgo="),
        "data: images cannot reach the network");
  Check(IsAllowedSubresource(
            origin, "blob:http://127.0.0.1:8123/9f2c-uuid"),
        "blob minted by the UI origin loads");
  const std::string_view refused_subresources[] = {
      "https://example.com/tracker.js",
      "http://127.0.0.1:9999/api",
      "wss://127.0.0.1:8123/live",
      "ws://example.com/live",
      "blob:https://example.com/9f2c-uuid",
      "blob:http://127.0.0.1:9999/9f2c-uuid",
      "file:///C:/secret.txt",
      "data:text/html, <script>alert(1)</script>",
  };
  for (std::string_view url : refused_subresources) {
    Check(!IsAllowedSubresource(origin, url),
          std::string("subresource refused: ") + std::string(url));
  }

  bool credentials = false;
  Check(IsAllowedHarDownload(origin, "http://127.0.0.1:8123/api/requests/har?rows=1", &credentials) && !credentials, "HAR export allowed");
  Check(IsAllowedHarDownload(origin, "http://127.0.0.1:8123/api/requests/har?rows=1&credential_values=1", &credentials) && credentials, "HAR credential flag");
  Check(!IsAllowedHarDownload(origin, "http://127.0.0.1:8123/api/requests/har"), "HAR needs query");
  Check(!IsAllowedHarDownload(origin, "http://127.0.0.1:9999/api/requests/har?rows=1"), "HAR other port refused");
  Check(!IsAllowedHarDownload(origin, "https://example.com/api/requests/har?rows=1"), "HAR external refused");
  Check(!IsAllowedHarDownload(origin, "http://127.0.0.1:8123/api/requests/har2?rows=1"), "HAR exact path");
  if (failures != 0) {
    std::cerr << failures << " windows_host_url_policy failures\n";
    return 1;
  }
  std::cout << "windows_host_url_policy_test: all checks passed\n";
  return 0;
}
