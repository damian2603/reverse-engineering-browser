//! End-to-end tests of `reb-api mcp`, the stdio MCP projection of the
//! loopback API. They stay one test binary (`--test mcp_stdio`), linked once,
//! with one child module per topic beside this file. The shared harness is in
//! support.rs.
// Uses Unix session_launch / POSIX shell launcher fixtures.
#[cfg(unix)]
mod agent_sessions;
mod annotations_at_scale;
mod calls_in_flight;
mod content_boundary;
// Requires Windows AppContainer/WFP network sandbox; js_worker_alloc::contain() intentionally fails closed on Windows.
#[cfg(unix)]
mod cookbook;
mod debugger_observations;
// Uses a POSIX /bin/sh worker script with mode 0700.
#[cfg(unix)]
mod large_session;
mod live_endpoint;
mod native_debugger;
mod openapi_projection;
mod permissions;
// Uses Unix executable shell scripts and macOS bundle layout fixtures.
#[cfg(unix)]
mod real_launcher;
mod session_options;
// Uses Unix launcher scripts and session_launch fixtures.
#[cfg(unix)]
mod session_stores;
mod startup;
mod support;
mod wasm_runs;

// The JavaScript worker re-runs this harness with `--ignored --exact
// __reb_javascript_worker`, so the entry stays at the crate root, where its
// test path is the bare name.
origin_trace_backend::javascript_worker_test_entry!();
