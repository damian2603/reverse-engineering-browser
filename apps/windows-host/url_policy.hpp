// The Windows host's navigation boundary, kept free of Win32 and WebView2
// types so it is unit-tested on every platform. The host shows exactly one
// thing: the Origin Trace UI served by the backend on a numeric loopback
// address. Everything else is refused, including hostnames that usually
// resolve to loopback ("localhost" is a name, and names can be rebound),
// https (the backend speaks plain http on loopback; accepting https would
// invite certificate-error handling this shell must never grow), userinfo,
// fragments, and any other port than the one the session started with.
// Captured page content reaches this UI as text (the macOS rule); this
// policy is the second wall: even if UI code were tricked into navigating
// or fetching outward, the shell cancels it.

#ifndef REB_WINDOWS_HOST_URL_POLICY_HPP_
#define REB_WINDOWS_HOST_URL_POLICY_HPP_

#include <cstdint>
#include <string>
#include <string_view>

namespace reb::windows_host {

// The one origin the shell may show. `host` is canonical: dotted decimal
// for IPv4 loopback (127.0.0.0/8), "::1" for IPv6 loopback.
struct LoopbackOrigin {
  std::string host;
  std::uint16_t port = 0;

  // "http://127.0.0.1:8123" / "http://[::1]:8123", no trailing slash.
  std::string Serialize() const {
    if (host.find(':') != std::string::npos)
      return "http://[" + host + "]:" + std::to_string(port);
    return "http://" + host + ":" + std::to_string(port);
  }
};

namespace detail {

inline bool IsDigit(char c) { return c >= '0' && c <= '9'; }

// Strict dotted-decimal IPv4: four octets, no leading zeros (a leading
// zero means octal to some parsers; Chromium and this policy must never
// disagree about which address a string names).
inline bool ParseIpv4Loopback(std::string_view text, std::string& canonical) {
  std::uint32_t octets[4] = {0, 0, 0, 0};
  std::size_t pos = 0;
  for (int part = 0; part < 4; ++part) {
    const std::size_t start = pos;
    std::uint32_t value = 0;
    while (pos < text.size() && IsDigit(text[pos])) {
      value = value * 10 + static_cast<std::uint32_t>(text[pos] - '0');
      if (value > 255)
        return false;
      ++pos;
    }
    const std::size_t digits = pos - start;
    if (digits == 0 || digits > 3)
      return false;
    if (digits > 1 && text[start] == '0')
      return false;
    octets[part] = value;
    if (part < 3) {
      if (pos >= text.size() || text[pos] != '.')
        return false;
      ++pos;
    }
  }
  if (pos != text.size() || octets[0] != 127)
    return false;
  canonical = std::to_string(octets[0]) + "." + std::to_string(octets[1]) +
              "." + std::to_string(octets[2]) + "." +
              std::to_string(octets[3]);
  return true;
}

// Only the exact "::1" spelling is accepted for IPv6 loopback. Expanded
// forms ("0:0:0:0:0:0:0:1") are refused rather than canonicalized: the
// backend publishes 127.0.0.1, and a shell that accepts one spelling has
// no parser-differential surface at all.
inline bool ParseHost(std::string_view text, std::string& canonical) {
  if (text == "[::1]") {
    canonical = "::1";
    return true;
  }
  return ParseIpv4Loopback(text, canonical);
}

inline bool ParsePort(std::string_view text, std::uint16_t& port) {
  if (text.empty() || text.size() > 5)
    return false;
  if (text.size() > 1 && text[0] == '0')
    return false;
  std::uint32_t value = 0;
  for (char c : text) {
    if (!IsDigit(c))
      return false;
    value = value * 10 + static_cast<std::uint32_t>(c - '0');
  }
  if (value == 0 || value > 65535)
    return false;
  port = static_cast<std::uint16_t>(value);
  return true;
}

// Splits "scheme://authority/path?query" for the two schemes this policy
// ever allows a host in. Returns false on anything malformed: controls,
// spaces, backslashes, non-ASCII, userinfo, a fragment, or a missing
// explicit port. The path itself is not inspected beyond that: it is the
// backend's own routing.
inline bool ParseHostedUrl(std::string_view url,
                           std::string_view scheme,
                           LoopbackOrigin& origin) {
  for (char c : url) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte <= 0x20 || byte == 0x7f || byte >= 0x80 || c == '\\' ||
        c == '#')
      return false;
  }
  const std::string prefix = std::string(scheme) + "://";
  if (!url.starts_with(prefix))
    return false;
  const std::string_view rest = url.substr(prefix.size());
  const std::size_t authority_end = rest.find_first_of("/?");
  const std::string_view authority = rest.substr(0, authority_end);
  if (authority.empty() || authority.find('@') != std::string_view::npos)
    return false;
  // The port colon is the last colon outside an IPv6 bracket pair.
  std::size_t colon = std::string_view::npos;
  if (authority.starts_with('[')) {
    const std::size_t close = authority.find(']');
    if (close == std::string_view::npos || close + 1 >= authority.size() ||
        authority[close + 1] != ':')
      return false;
    colon = close + 1;
  } else {
    colon = authority.rfind(':');
    if (colon == std::string_view::npos)
      return false;
  }
  std::string host;
  if (!ParseHost(authority.substr(0, colon), host))
    return false;
  std::uint16_t port = 0;
  if (!ParsePort(authority.substr(colon + 1), port))
    return false;
  origin.host = host;
  origin.port = port;
  return true;
}

}  // namespace detail

// Validates the URL the shell is asked to open (from --url or the backend
// endpoint file) and pins the origin every later navigation must match.
inline bool ParseLoopbackUrl(std::string_view url,
                             LoopbackOrigin& origin,
                             std::string& error) {
  if (!detail::ParseHostedUrl(url, "http", origin)) {
    error =
        "refusing non-loopback UI URL (want http://127.0.0.1:<port> or "
        "http://[::1]:<port>, explicit port, no userinfo/fragment): " +
        std::string(url);
    return false;
  }
  return true;
}

// Top-level and frame navigations: the pinned origin, or about:blank
// (the control's own initial document). Nothing else, ever.
inline bool IsAllowedNavigation(const LoopbackOrigin& origin,
                                std::string_view url) {
  if (url == "about:blank")
    return true;
  LoopbackOrigin candidate;
  return detail::ParseHostedUrl(url, "http", candidate) &&
         candidate.host == origin.host && candidate.port == origin.port;
}

// Subresources the UI itself loads. Same-origin http and ws (the UI's
// live channel, if it opens one, stays on the pinned port), blob: URLs
// minted by that origin, and data: URLs, which cannot reach the network
// and which the UI uses for inline images. Everything else is cancelled
// before it leaves the machine.
inline bool IsAllowedSubresource(const LoopbackOrigin& origin,
                                 std::string_view url) {
  if (IsAllowedNavigation(origin, url))
    return true;
  LoopbackOrigin candidate;
  if (detail::ParseHostedUrl(url, "ws", candidate))
    return candidate.host == origin.host && candidate.port == origin.port;
  if (url.starts_with("data:"))
    return url.find_first_of(" \t\r\n") == std::string_view::npos;
  if (url.starts_with("blob:")) {
    // blob:http://127.0.0.1:<port>/<uuid> — the embedded origin must be
    // the pinned one; a blob minted elsewhere is not ours to load.
    return IsAllowedNavigation(origin, url.substr(5));
  }
  return false;
}

// HAR save (slice 3): the only download the shell ever lets through is
// the backend's own HAR export on the pinned origin, exact path, with a
// query naming the rows. The page chooses rows; the native save dialog
// chooses the destination. credential_values=1 is reported so the shell
// can warn before writing credential values to disk.
inline bool IsAllowedHarDownload(const LoopbackOrigin& origin,
                                 std::string_view url,
                                 bool* credential_values = nullptr) {
  if (credential_values != nullptr)
    *credential_values = false;
  if (!IsAllowedNavigation(origin, url))
    return false;
  const std::string prefix = origin.Serialize() + "/api/requests/har?";
  if (!url.starts_with(prefix))
    return false;
  const std::string_view query = url.substr(prefix.size());
  if (query.empty())
    return false;
  if (credential_values != nullptr &&
      (query == "credential_values=1" ||
       query.starts_with("credential_values=1&") ||
       query.find("&credential_values=1&") != std::string_view::npos ||
       query.ends_with("&credential_values=1")))
    *credential_values = true;
  return true;
}

}  // namespace reb::windows_host

#endif  // REB_WINDOWS_HOST_URL_POLICY_HPP_
