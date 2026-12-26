//! Containment of the `--graph-layout-worker` process: no core dump or
//! interactive crash dialog, and a watchdog that ends it at the resident
//! memory limit.
use super::{MEMORY, MEMORY_EXIT};
use std::{sync::atomic::Ordering::Relaxed, time::Duration};

/// The worker writes no core dump. A crash is this graph's outcome, and a
/// dump would hold an image of the request's graphs. On Linux a piped
/// `core_pattern` (Apport, systemd-coredump) ignores `RLIMIT_CORE` and keeps
/// the crashed process, with its reply pipe open, until the helper returns,
/// so the crash and the graphs after it would wait on the helper. A process
/// that is not dumpable is never dumped, so it ends at once and its signal
/// names the crash.
#[cfg(unix)]
pub(super) fn no_core_dump() -> std::io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit only reads the limit it is given.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    {
        let off: libc::c_ulong = 0;
        // SAFETY: PR_SET_DUMPABLE takes one integer and changes only this process.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, off) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn no_core_dump() -> std::io::Result<()> {
    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetErrorMode(mode: u32) -> u32;
    }
    // Windows does not create POSIX core files. Suppress crash and critical
    // error dialogs so a failed disposable worker closes its reply pipe.
    // SAFETY: SetErrorMode updates only this process's error mode bitmask.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    Ok(())
}

pub(super) fn watch_memory() -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("memory watchdog".to_owned())
        .spawn(|| {
            loop {
                std::thread::sleep(Duration::from_millis(20));
                if resident_peak() > MEMORY.load(Relaxed) {
                    terminate_worker();
                }
            }
        })
        .map(drop)
}

#[cfg(unix)]
fn terminate_worker() -> ! {
    // SAFETY: _exit ends the process without unwinding or locks.
    unsafe { libc::_exit(MEMORY_EXIT) };
}

#[cfg(windows)]
fn terminate_worker() -> ! {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
    // SAFETY: terminates this process immediately without unwinding or locks.
    unsafe {
        TerminateProcess(GetCurrentProcess(), MEMORY_EXIT as u32);
        std::hint::unreachable_unchecked()
    }
}

#[cfg(unix)]
fn resident_peak() -> u64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: getrusage fills the zeroed struct it is given.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return 0;
    }
    // SAFETY: zeroed and then filled by the kernel.
    let peak = unsafe { usage.assume_init() }.ru_maxrss.max(0) as u64;
    // macOS reports bytes, Linux kibibytes.
    if cfg!(target_os = "macos") {
        peak
    } else {
        peak.saturating_mul(1024)
    }
}

#[cfg(windows)]
fn resident_peak() -> u64 {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    #[repr(C)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }
    #[link(name = "psapi")]
    unsafe extern "system" {
        fn GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut ProcessMemoryCountersEx,
            size: u32,
        ) -> i32;
    }
    let mut counters = std::mem::MaybeUninit::<ProcessMemoryCountersEx>::zeroed();
    let size = std::mem::size_of::<ProcessMemoryCountersEx>() as u32;
    // SAFETY: `cb` is set to the exact struct size and memory is writable.
    let ok = unsafe {
        (*counters.as_mut_ptr()).cb = size;
        GetProcessMemoryInfo(GetCurrentProcess(), counters.as_mut_ptr(), size)
    };
    if ok == 0 {
        return 0;
    }
    // SAFETY: GetProcessMemoryInfo succeeded and filled `counters`.
    unsafe { counters.assume_init() }.peak_working_set_size as u64
}
