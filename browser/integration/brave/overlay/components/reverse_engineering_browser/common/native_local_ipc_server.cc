// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "native_local_ipc_server.h"

#include <utility>

namespace reb {

#if defined(_WIN32)
namespace native_local_ipc_server_detail {

UserOnlySecurity::UserOnlySecurity() noexcept {
  const std::vector<std::byte>& user = CurrentUserSid();
  if (user.empty()) {
    return;
  }
  const DWORD acl_size =
      static_cast<DWORD>(sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) +
                         GetLengthSid(UNSAFE_BUFFERS(const_cast<std::byte*>(user.data()))));
  acl_.resize(acl_size);
  auto* acl = UNSAFE_BUFFERS(reinterpret_cast<ACL*>(acl_.data()));
  if (InitializeAcl(acl, acl_size, ACL_REVISION) == FALSE ||
      AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS,
                          UNSAFE_BUFFERS(const_cast<std::byte*>(user.data()))) == FALSE ||
      InitializeSecurityDescriptor(&descriptor_, SECURITY_DESCRIPTOR_REVISION) == FALSE ||
      SetSecurityDescriptorOwner(&descriptor_,
                                 UNSAFE_BUFFERS(const_cast<std::byte*>(user.data())),
                                 FALSE) == FALSE ||
      SetSecurityDescriptorDacl(&descriptor_, TRUE, acl, FALSE) == FALSE ||
      SetSecurityDescriptorControl(&descriptor_, SE_DACL_PROTECTED, SE_DACL_PROTECTED) ==
          FALSE) {
    return;
  }
  attributes_.nLength = sizeof(attributes_);
  attributes_.lpSecurityDescriptor = &descriptor_;
  // The endpoint is the browser process's own; no child inherits it.
  attributes_.bInheritHandle = FALSE;
  valid_ = true;
}

UserOnlySecurity::~UserOnlySecurity() = default;

}  // namespace native_local_ipc_server_detail
#endif  // defined(_WIN32)

NativeLocalIpcServer::NativeLocalIpcServer() = default;

NativeLocalIpcServer::NativeLocalIpcServer(NativeLocalIpcServer&&) noexcept = default;

NativeLocalIpcServer& NativeLocalIpcServer::operator=(NativeLocalIpcServer&&) noexcept =
    default;

NativeLocalIpcServer::~NativeLocalIpcServer() = default;

NativeLocalIpcServer::State::State() = default;

NativeLocalIpcServer::State::~State() {
#if defined(_WIN32)
  if (pending >= 0) {
    if (connect_pending) {
      CancelIoEx(Pending(), &connect_overlapped);
      DWORD transferred = 0;
      static_cast<void>(
          GetOverlappedResult(Pending(), &connect_overlapped, &transferred, TRUE));
    }
    CloseHandle(Pending());
  }
  if (connect_event != 0) {
    CloseHandle(reinterpret_cast<HANDLE>(connect_event));
  }
#else
  if (listener >= 0) {
    close(listener);
    unlink(path.c_str());
  }
#endif
}

}  // namespace reb
