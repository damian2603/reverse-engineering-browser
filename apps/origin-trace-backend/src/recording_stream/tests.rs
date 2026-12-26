//! Tests of the reader against independent writers and executors.
pub(crate) mod asm;
mod cases;
// Submodules below use Unix FileExt, getrusage, geteuid, PermissionsExt, or symlinks.
#[cfg(unix)]
mod changed;
mod damage;
mod decode;
#[cfg(unix)]
mod definitions;
#[cfg(unix)]
mod dispatch;
pub(crate) mod dispatch_labels;
mod dispatch_places;
mod dispatch_reads;
pub(crate) mod dispatch_small;
mod dump;
pub(crate) mod files;
mod fuzz;
mod golden;
mod growing;
mod handler_order;
mod held;
mod inputs;
mod inputs_more;
mod inputs_rules;
mod js_cases;
#[cfg(unix)]
mod js_folder;
#[cfg(unix)]
mod js_folder_cases;
mod js_fuzz;
mod js_ref;
mod jspi;
#[cfg(unix)]
mod large;
mod legacy_exceptions;
pub(crate) mod light;
mod light_wasm;
pub(crate) mod reader;
mod recording_verdict;
pub(crate) mod reference;
mod refusals;
#[cfg(unix)]
mod repair;
mod scripts;
#[cfg(unix)]
mod service;
mod stale;
mod verdicts;
mod wasm_js_wasm;
mod writer;
