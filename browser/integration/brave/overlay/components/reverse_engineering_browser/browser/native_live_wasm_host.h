// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_BROWSER_NATIVE_LIVE_WASM_HOST_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_BROWSER_NATIVE_LIVE_WASM_HOST_H_

namespace reb {

// The live Wasm instance command socket, protocol/live-wasm-instance-v1.md.
// Enabled only by --reb-live-wasm=<socket path>; without it nothing is
// created and nothing listens. Called on the browser UI thread before the
// first renderer launches, like the pausing debugger's host.
//
// Each well-formed command hops to the renderer agents of the shown
// frames, one frame at a time under the reply deadline: the agent whose
// registry holds the instance answers for it, and until one does -- no
// frame, no agent, no registered instance -- a list reports the
// unsupported state and every action is refused `unavailable` with
// nothing read, written or entered.
[[nodiscard]] bool IsNativeLiveWasmEnabled();
void StartNativeLiveWasmHost();

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_BROWSER_NATIVE_LIVE_WASM_HOST_H_
