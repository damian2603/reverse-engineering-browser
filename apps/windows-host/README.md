# Windows WebView2 host (minimal shell)

`reb-windows-host.exe` is slice 2 of the WebView2 host scope in
[`docs/development/windows-acceptance-plan.md`](../../docs/development/windows-acceptance-plan.md):
a window pinned to the backend's loopback UI. Slice 3 adds the native
menu (Session info, Settings zoom/remember-size persisted in the
profile, About) and the HAR save dialog: the only download allowed is
the backend's `/api/requests/har` export on the pinned origin, to a
destination picked in the native save dialog, with a warning when the
export includes credential values. It is still not the macOS host
(`apps/research-ui/macos/`): no agent bridge, no stored-evidence
offline mode, no full settings panes. "Origin Trace on Windows" is
launcher + backend + this shell (or the loopback UI in a browser, slice
1), and release notes must say exactly that.

## Run

The launcher owns the session; the shell is one of its children:

```sh
python scripts/windows/run_live_session.py --webview-host \
  --session-root <dir> --build-dir build-windows/Release \
  --backend <origin-trace-backend.exe> [--brave-binary <brave.exe>]
```

The launcher starts the shell after the backend endpoint is ready,
pointing it at the session's endpoint file. Closing the window ends
the session: the launcher drains Brave, broker, receiver, console and
backend in its usual order and finishes the recording last. Stopping
the launcher first closes the window (`WM_CLOSE`) before the middle
group, so the UI never outlives its backend.

Standalone, against an already-running backend:

```sh
reb-windows-host.exe --url http://127.0.0.1:<port>
reb-windows-host.exe --endpoint-file <session>\research-ui.endpoint
reb-windows-host.exe --url http://127.0.0.1:<port> --check
```

`--check` validates arguments and the WebView2 runtime and exits
without a window. `--smoke-test` opens a hidden window, loads the URL,
and exits 0 only after a successful navigation; CI runs it against a
local fixture page that also tries to reach outward, and asserts the
shell blocked those attempts (`scripts/windows/test_webview2_host.py`).

Exit codes: 0 clean close, 2 argument/policy refusal, 3 already
running for this profile, 4 no usable WebView2 runtime, 5 startup or
smoke navigation failure, 6 WebView2 process failure. Every refusal
names its reason on stderr and, in windowed mode, in a message box.

## Security boundary

The shell shows exactly one origin: numeric loopback `http` with an
explicit port, pinned from the start URL (`url_policy.hpp`, unit-tested
on every platform by `tests/windows_host_url_policy_test.cpp`).
`localhost`, https, userinfo, fragments, shorthand address spellings
and every other port are refused at startup. After that, in the shell:

- top-level and frame navigation outside the pinned origin is
  cancelled; new-window requests are handled and dropped (no second
  window, no hand-off to the default browser);
- subresources outside the origin are answered 403 before they leave
  the machine; same-origin `ws:` and UI-minted `blob:`/`data:` loads
  still work;
- downloads are cancelled except the backend HAR export above, which
  writes only where the native save dialog says, every permission request is denied, and a basic-auth
  challenge is cancelled rather than prompting for a password the
  backend never asks for;
- host objects and web messages are disabled, DevTools are disabled,
  browser extensions are disabled, OS-account single sign-on is
  disabled, and no remote-debugging port is ever added. Page content
  has no bridge to this process; captured content still reaches the UI
  as text, never executable HTML, as on macOS.

Single instance is per user-data folder (mutex plus WebView2's
exclusive user-data access): a second launch focuses the running
window and exits 3 instead of opening a second UI against a possibly
different session. The default profile is
`%LOCALAPPDATA%\ReverseEngineeringBrowser\WebView2`, separate from the
researcher's own browsers; `--user-data-dir` overrides it.

## Runtime strategy

Evergreen by default: the WebView2 runtime installed with Windows/Edge
is used as-is, so the ZIP carries no runtime and security fixes arrive
with the OS. The cost is determinism — the runtime version is whatever
the machine has, with 120.0.0.0 as the floor this shell's boundary
needs, refused by name below that (including by `--check`, exit 4,
with the download page and the offline standalone installer named).
`--runtime-dir <folder>` is the fixed-version alternative: a folder
holding `msedgewebview2.exe` from a fixed WebView2 runtime
distribution, validated before startup; the launcher passes it through
as `--webview-runtime-dir`. The packaging decision and its open points
are in
[`docs/development/windows-webview2-runtime-decision.md`](../../docs/development/windows-webview2-runtime-decision.md);
the shell supports both modes and reports which one it found via
`--check` (`runtime_mode=evergreen|fixed`).

The SDK is the pinned `Microsoft.Web.WebView2` NuGet package, fetched
by CMake with a SHA-256 check like the decoder's zlib, and the loader
is linked statically (`WebView2LoaderStatic.lib`), so no
`WebView2Loader.dll` ships beside the executable. The package license
and notice are copied beside it as `webview2-LICENSE.txt` /
`webview2-NOTICE.txt`, and `package_zip.py` refuses a package without
them — or with a stray loader DLL, which would mean a build shape the
package does not carry.
