#ifndef REB_SERVICES_LOCAL_RESOURCES_HPP_
#define REB_SERVICES_LOCAL_RESOURCES_HPP_

#if !defined(_WIN32)
#include <unistd.h>
#endif

#include <string>
#include <utility>

#include "reb/local_ipc.hpp"

namespace reb::services {

class ScopedDescriptor final {
 public:
  explicit ScopedDescriptor(const int descriptor = -1) : descriptor_(descriptor) {}
  ScopedDescriptor(const ScopedDescriptor&) = delete;
  ScopedDescriptor& operator=(const ScopedDescriptor&) = delete;
  ~ScopedDescriptor() { CloseLocalIpc(descriptor_); }

  [[nodiscard]] int get() const noexcept { return descriptor_; }
  [[nodiscard]] bool is_valid() const noexcept { return descriptor_ >= 0; }

 private:
  int descriptor_;
};

// Removes the socket file a listener created. A Windows named pipe has no
// file to remove and vanishes with its listener, so this owns nothing there.
class ScopedSocketPath final {
 public:
  explicit ScopedSocketPath(std::string path) : path_(std::move(path)) {}
  ScopedSocketPath(const ScopedSocketPath&) = delete;
  ScopedSocketPath& operator=(const ScopedSocketPath&) = delete;
  ~ScopedSocketPath() {
#if !defined(_WIN32)
    if (!path_.empty()) {
      unlink(path_.c_str());
    }
#endif
  }

 private:
  std::string path_;
};

}  // namespace reb::services

#endif  // REB_SERVICES_LOCAL_RESOURCES_HPP_
