#!/usr/bin/env python3
"""Replays the threads of a session's recording, offline, with reb-replay.

  tools/replay-recording.py --session <session folder> --program <reb-replay> \\
      --confirm-offline-execution [--stream N] [--global DUMP.json[.gz]] \\
      [--worker-global DUMP.json[.gz]]... [--values RECIPE.json] [--v8-flags FLAGS] [--seconds N]

A stream is the recording of one thread. Without --stream every stream is replayed,
one after the other, and each gets a line: matched, or where and why not.

A thread gets the dump of its own kind of global. Each dump says which one it is of,
so --worker-global can be given once for each kind of worker a page has. When dumps
are given and none is of a thread's kind, that thread is not replayed: with another
global it would leave its recording for a reason that is not the page's.

It runs the page's recorded code again, so it asks for that confirmation each
time, and SAFETY.md says when it may be used. The program runs without a network
and, on macOS and Windows, reads and writes only what it needs; on Linux only
the network is taken away. Where the network cannot be taken away nothing runs.

The recipe of --values is checked before anything runs. What the replay found at its
places is in values.jsonl (docs/product/replay-tool-v1.md, "Values"), and a line for
each place says how often it was read, or why it was not.

Every run gets a new folder, <session>/recording-replays/<number>/, beside the
recording and never in it. Its run.json says that a replay made the folder, and the
stream it holds keeps its number. The backend reads it when a request names that
replay (`replay=<number>`), marks every such answer, and never takes it for the
recording. Evidence packages leave it out, and `capture clear` removes it with the
recording.

A run without a verdict stays, with what the program printed in program.log, and so
does one that the program refused. With --discard-failed their folders go, as they
hold nothing of the page's run. With --owner-pid the run ends when that process is not
the parent any more, so that a program that was killed leaves no replay behind, and the
first line printed is the folder, so that the owner can remove it when this is killed.

The exit code is the program's: 0 matched, 3 left the recording, 4 refused,
5 matched what a recording that is not whole holds, 2 could not start, and 1
when the program failed or was stopped. Of several streams it is the worst one's.
"""
import argparse
import contextlib
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import time

WINDOWS = sys.platform == "win32"
if not WINDOWS:
    import fcntl

FOLDER = "recording-replays"
LOCK = "recorder.lock"
REFUSED = 4
VERDICTS = {0: "matched", 3: "left", REFUSED: "refused", 5: "matched_incomplete"}
CANNOT_START = 2
FAILED = 1
# The exit codes from the worst to the best, for a run of several streams.
WORST_FIRST = (FAILED, 3, REFUSED, CANNOT_START, 5, 0)
THREADS = {1: "main thread", 2: "dedicated worker", 3: "shared worker", 4: "service worker", 5: "worklet",
           6: "audio worklet"}
# The global each kind of thread has, as its dump names it, and the file in which
# `collect.mjs --page full` leaves that dump. No dump is made of the other worklets,
# whose globals the recording does not tell apart.
GLOBALS = {1: ("Window", "full.json"), 2: ("DedicatedWorkerGlobalScope", "worker.json"),
           3: ("SharedWorkerGlobalScope", "shared-worker.json"), 4: ("ServiceWorkerGlobalScope", "service-worker.json"),
           6: ("AudioWorkletGlobalScope", "audio-worklet.json")}
MIB = 1 << 20
# The replay of a complete stream is as long as the stream, and that of a light one
# as long as the steps it adds, which nothing tells beforehand. So the free disk is
# looked at while the program runs. What stays free is the artifact receiver's
# reserve: a replay never takes the disk a session needs.
RESERVE = 4096 * MIB
LOOK_EVERY = 0.2
# The largest dump of a browser's global is under 6 MiB.
MOST_REPORT = 16 * 1024 * 1024
MOST_LOG = 1024 * 1024
MOST_INPUT = 64 * MIB
ENDINGS = ("stream_end", "process_exit", "neither")
# Enough for every reason reb-recording-verify has for what the browser said.
MOST_REASONS = 8
MOST_REASON = 300
# V8's own data, which the browser's build leaves beside the program.
PROGRAM_DATA = ("icudtl.dat", "snapshot_blob.bin")
# What run.json repeats of the program's report.
MOST_WHY = 2000
OLDER = ("this program is older than the browser that made the recording, and the reb-replay built with that "
         "browser may play it")
# A line of values.jsonl repeats what did not change since the one before, so a long
# replay of a large state can take more than all else here.
MOST_VALUES = 1024 * MIB
LOOK_AT_DISK = 16 * MIB


class Refused(Exception):
    """A reason why nothing was run."""


def private_folder(path, what):
    if WINDOWS:
        _windows_private_folder(path, what)
        return
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        raise Refused(f"{path} does not exist, so there is no {what}") from None
    if not stat.S_ISDIR(found.st_mode) or found.st_uid != os.geteuid() or found.st_mode & 0o077:
        raise Refused(f"{path} is not a private folder of this user")


@contextlib.contextmanager
def held(recording):
    """Keeps a clear from removing the recording while it is read.

    A recorder that still runs holds the same lock for itself."""
    if WINDOWS:
        with _windows_held(recording):
            yield
        return
    try:
        descriptor = os.open(recording / LOCK, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise Refused(f"{recording} has no {LOCK}, so no recorder made it") from None
    except OSError as error:
        raise Refused(f"{recording / LOCK}: {error.strerror}") from None
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("the recording is still being written or is being cleared; end the session first") from None
        yield
    finally:
        os.close(descriptor)


def quoted(path):
    text = str(path)
    if any(ord(letter) < 32 for letter in text):
        raise Refused(f"{text!r} cannot be named in a sandbox profile")
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def rules(kind, paths):
    return "".join(f"({kind} {quoted(path)})" for path in paths)


def darwin_profile(program, recording, out):
    """A sandbox that denies everything a replay does not need.

    The program may read itself and the two files it was built with, the recording and
    its own folder, and the system's libraries. It may write its own folder, signal
    itself, and nothing else: no network, no other process, no other file. What else
    stands beside the program is not its business: it may stand among downloads."""
    readable = [recording, out]
    files = [program, *(program.with_name(name) for name in PROGRAM_DATA)]
    ancestors = sorted({str(parent) for path in [*files, *readable] for parent in path.parents})
    system = rules("subpath", ["/usr/lib", "/System"])
    return (f"(version 1)(deny default)"
            f"(allow process-exec (literal {quoted(program)}))"
            f"(allow file-read* {rules('literal', ['/', '/dev/null', '/dev/random', '/dev/urandom'])}{system})"
            # The data volume is also reachable under /System.
            f"(deny file-read* {rules('subpath', ['/System/Volumes/Data'])})"
            f"(allow file-read* {rules('subpath', readable)}{rules('literal', files)})"
            f"(allow file-read-metadata {rules('literal', ancestors)})"
            f"(allow file-map-executable (literal {quoted(program)}){system})"
            f"(allow file-write* (subpath {quoted(out)})(literal \"/dev/null\"))"
            "(allow sysctl-read)(allow signal (target self))")


def isolated(command, recording, out):
    """The command, cut off from what it does not need, and what that covers.

    On Windows the command comes back with the sandbox that starts it,
    because an AppContainer is made by the process that starts the program,
    not by a program in front of it."""
    if WINDOWS:
        _windows_check_appcontainer()
        return _WindowsSandbox(command, recording, out), WINDOWS_DESCRIPTION
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists():
        profile = darwin_profile(Path(command[0]), recording, out)
        return (["/usr/bin/sandbox-exec", "-p", profile, *command],
                "sandbox-exec: no network; reads the recording, its own files and folder, and the system's "
                "libraries; writes its own folder; signals itself only")
    if sys.platform.startswith("linux") and shutil.which("unshare"):
        prefix = ["unshare", "--user", "--map-root-user", "--net"]
        if subprocess.run([*prefix, "true"], capture_output=True, check=False).returncode == 0:
            return ([*prefix, *command],
                    "unshare: no network ONLY. The program can read, write and signal whatever this user can")
    raise Refused("this machine has no way to run the program without a network "
                  "(sandbox-exec, unshare or an AppContainer)")


# --- Windows: an AppContainer with zero capabilities in a Job Object. ---
#
# The same contract as the macOS sandbox, in the terms Windows has. Each run
# gets its own AppContainer profile, created for the run and deleted after it,
# with no capabilities at all: without internetClient or
# privateNetworkClientServer Windows denies the program every network,
# loopback included. The profile's SID is the run's alone (the name carries
# random bytes), so the file access granted to it below can be revoked after
# the run, and a grant a killed launcher could not revoke names a SID no
# later process holds. The grants are read on the program, V8's data beside
# it, the recording and the run's folder, write in the run's folder, and
# traverse-only on the folders above them, so the program can reach what it
# may read without listing or reading anything else of the user's. System
# libraries come through ALL APPLICATION PACKAGES, as they do for the
# contained JavaScript worker. A Job Object holds the program to one process
# with no child processes and no user interface, and kills it when the job
# closes, so a launcher that dies leaves no replay behind. What Windows
# itself keeps writable for an AppContainer is its profile folder; the
# profile is the run's own and is deleted with it.
#
# Nothing here runs on another platform: the Win32 API is loaded lazily, and
# every failure to set the sandbox up refuses the run. There is no fallback
# to running the program uncontained.

WINDOWS_DESCRIPTION = ("AppContainer with zero capabilities in a Job Object: no network; reads the program, "
                       "V8's data beside it, the recording and its own folder; writes its own folder; "
                       "one process and no child processes; the throwaway profile folder Windows keeps "
                       "for it is deleted after the run")

# Access masks and constants, as winnt.h and winbase.h name them.
_FILE_READ_DATA = 0x00000001
_FILE_WRITE_DATA = 0x00000002
_FILE_APPEND_DATA = 0x00000004
_FILE_READ_EA = 0x00000008
_FILE_WRITE_EA = 0x00000010
_FILE_TRAVERSE = 0x00000020
_FILE_DELETE_CHILD = 0x00000040
_FILE_READ_ATTRIBUTES = 0x00000080
_FILE_WRITE_ATTRIBUTES = 0x00000100
_DELETE = 0x00010000
_READ_CONTROL = 0x00020000
_WRITE_DAC = 0x00040000
_WRITE_OWNER = 0x00080000
_SYNCHRONIZE = 0x00100000
_GENERIC_ALL = 0x10000000
_GENERIC_EXECUTE = 0x20000000
_GENERIC_WRITE = 0x40000000
_GENERIC_READ = 0x80000000
_FILE_ALL_ACCESS = 0x001F01FF
# The masks evidence_guard.hpp holds a private folder to: nobody but the
# current user and the trusted principals may write, and for the recording
# nobody else may read or execute either.
_WRITE_MASK = (_FILE_WRITE_DATA | _FILE_APPEND_DATA | _FILE_WRITE_EA | _FILE_WRITE_ATTRIBUTES |
               _FILE_DELETE_CHILD | _DELETE | _WRITE_DAC | _WRITE_OWNER | _GENERIC_WRITE | _GENERIC_ALL)
_CONTENT_MASK = (_WRITE_MASK | _FILE_READ_DATA | _FILE_TRAVERSE | _FILE_READ_EA | _FILE_READ_ATTRIBUTES |
                 _GENERIC_READ | _GENERIC_EXECUTE)
# What an ancestor folder is granted: pass through to a named child, and
# nothing else. A leftover grant of this shape does not make a folder
# readable, so the private-folder check lets it stand.
_TRAVERSE_ONLY = _FILE_TRAVERSE | _SYNCHRONIZE | _FILE_READ_ATTRIBUTES | _READ_CONTROL
_REPARSE_POINT = 0x00000400
_INHERIT = 0x00000003  # OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
_TRUSTED_SIDS = ("S-1-5-18", "S-1-5-32-544", "S-1-3-4")  # SYSTEM, Administrators, OWNER RIGHTS
_BROAD_SIDS = ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-15-2-1", "S-1-15-2-2")
# Everyone, Authenticated Users, Users, ALL APPLICATION PACKAGES and ALL
# RESTRICTED APPLICATION PACKAGES: who already reaches the system folders
# and a program installed for everyone, so no grant is needed or attempted.
_MITIGATION_POLICY = (1 << 32) | (1 << 52) | (1 << 56)
# No legacy extension points, no images from remote devices, no images with a
# low mandatory label: the contained JavaScript worker's set. Dynamic code
# stays allowed, because V8's JIT is the program, and non-Microsoft binaries
# stay allowed, because the program and its libraries are not Microsoft's.

_win32_api = None
_appcontainer_checked = False


def _win32():
    """The Win32 calls the sandbox needs, with their signatures.

    Handles and pointers are declared, so nothing is truncated on a 64-bit
    Python. Loaded once, and only on Windows."""
    global _win32_api
    if _win32_api is not None:
        return _win32_api
    import ctypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", ctypes.c_uint32), ("descriptor", ctypes.c_void_p), ("inherit", ctypes.c_int)]

    class Overlapped(ctypes.Structure):
        _fields_ = [("internal", ctypes.c_size_t), ("internal_high", ctypes.c_size_t),
                    ("offset", ctypes.c_uint32), ("offset_high", ctypes.c_uint32), ("event", ctypes.c_void_p)]

    class StartupInfo(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_uint32), ("reserved", ctypes.c_wchar_p), ("desktop", ctypes.c_wchar_p),
                    ("title", ctypes.c_wchar_p), ("x", ctypes.c_uint32), ("y", ctypes.c_uint32),
                    ("x_size", ctypes.c_uint32), ("y_size", ctypes.c_uint32), ("x_chars", ctypes.c_uint32),
                    ("y_chars", ctypes.c_uint32), ("fill", ctypes.c_uint32), ("flags", ctypes.c_uint32),
                    ("show_window", ctypes.c_uint16), ("reserved2_size", ctypes.c_uint16),
                    ("reserved2", ctypes.c_void_p), ("stdin", ctypes.c_void_p), ("stdout", ctypes.c_void_p),
                    ("stderr", ctypes.c_void_p)]

    class StartupInfoEx(ctypes.Structure):
        _fields_ = [("startup", StartupInfo), ("attributes", ctypes.c_void_p)]

    class ProcessInformation(ctypes.Structure):
        _fields_ = [("process", ctypes.c_void_p), ("thread", ctypes.c_void_p),
                    ("process_id", ctypes.c_uint32), ("thread_id", ctypes.c_uint32)]

    class SecurityCapabilities(ctypes.Structure):
        _fields_ = [("sid", ctypes.c_void_p), ("capabilities", ctypes.c_void_p),
                    ("count", ctypes.c_uint32), ("reserved", ctypes.c_uint32)]

    class BasicJobLimits(ctypes.Structure):
        _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
                    ("flags", ctypes.c_uint32), ("minimum_working_set", ctypes.c_size_t),
                    ("maximum_working_set", ctypes.c_size_t), ("active_processes", ctypes.c_uint32),
                    ("affinity", ctypes.c_size_t), ("priority", ctypes.c_uint32),
                    ("scheduling", ctypes.c_uint32)]

    class IoCounters(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint64) for name in
                    ("read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes")]

    class ExtendedJobLimits(ctypes.Structure):
        _fields_ = [("basic", BasicJobLimits), ("io", IoCounters), ("process_memory", ctypes.c_size_t),
                    ("job_memory", ctypes.c_size_t), ("peak_process_memory", ctypes.c_size_t),
                    ("peak_job_memory", ctypes.c_size_t)]

    class UiRestrictions(ctypes.Structure):
        _fields_ = [("restrictions", ctypes.c_uint32)]

    class AclSize(ctypes.Structure):
        _fields_ = [("ace_count", ctypes.c_uint32), ("bytes_in_use", ctypes.c_uint32),
                    ("bytes_free", ctypes.c_uint32)]

    class AceHeader(ctypes.Structure):
        _fields_ = [("type", ctypes.c_uint8), ("flags", ctypes.c_uint8), ("size", ctypes.c_uint16)]

    class AllowedAce(ctypes.Structure):
        _fields_ = [("header", AceHeader), ("mask", ctypes.c_uint32), ("sid_start", ctypes.c_uint32)]

    class Trustee(ctypes.Structure):
        _fields_ = [("multiple", ctypes.c_void_p), ("multiple_operation", ctypes.c_int32),
                    ("form", ctypes.c_int32), ("type", ctypes.c_int32), ("name", ctypes.c_void_p)]

    class ExplicitAccess(ctypes.Structure):
        _fields_ = [("permissions", ctypes.c_uint32), ("mode", ctypes.c_int32),
                    ("inheritance", ctypes.c_uint32), ("trustee", Trustee)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    handle, pointer, dword, boolean = ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int
    signatures = [
        (kernel32, "CreateFileW", handle, [ctypes.c_wchar_p, dword, dword, ctypes.POINTER(SecurityAttributes),
                                           dword, dword, handle]),
        (kernel32, "CloseHandle", boolean, [handle]),
        (kernel32, "LockFileEx", boolean, [handle, dword, dword, dword, dword, ctypes.POINTER(Overlapped)]),
        (kernel32, "UnlockFileEx", boolean, [handle, dword, dword, dword, ctypes.POINTER(Overlapped)]),
        (kernel32, "CreateJobObjectW", handle, [pointer, ctypes.c_wchar_p]),
        (kernel32, "SetInformationJobObject", boolean, [handle, ctypes.c_int, pointer, dword]),
        (kernel32, "AssignProcessToJobObject", boolean, [handle, handle]),
        (kernel32, "TerminateJobObject", boolean, [handle, dword]),
        (kernel32, "InitializeProcThreadAttributeList", boolean,
         [pointer, dword, dword, ctypes.POINTER(ctypes.c_size_t)]),
        (kernel32, "UpdateProcThreadAttribute", boolean,
         [pointer, dword, ctypes.c_size_t, pointer, ctypes.c_size_t, pointer, pointer]),
        (kernel32, "DeleteProcThreadAttributeList", None, [pointer]),
        (kernel32, "CreateProcessW", boolean,
         [ctypes.c_wchar_p, ctypes.c_wchar_p, pointer, pointer, boolean, dword, pointer, ctypes.c_wchar_p,
          pointer, ctypes.POINTER(ProcessInformation)]),
        (kernel32, "ResumeThread", dword, [handle]),
        (kernel32, "TerminateProcess", boolean, [handle, dword]),
        (kernel32, "WaitForSingleObject", dword, [handle, dword]),
        (kernel32, "GetExitCodeProcess", boolean, [handle, ctypes.POINTER(dword)]),
        (kernel32, "OpenProcess", handle, [dword, boolean, dword]),
        (kernel32, "GetCurrentProcess", handle, []),
        (kernel32, "SetHandleInformation", boolean, [handle, dword, dword]),
        (kernel32, "LocalFree", pointer, [pointer]),
        (advapi32, "OpenProcessToken", boolean, [handle, dword, ctypes.POINTER(handle)]),
        (advapi32, "GetTokenInformation", boolean, [handle, ctypes.c_int, pointer, dword, ctypes.POINTER(dword)]),
        (advapi32, "GetLengthSid", dword, [pointer]),
        (advapi32, "EqualSid", boolean, [pointer, pointer]),
        (advapi32, "ConvertStringSidToSidW", boolean, [ctypes.c_wchar_p, ctypes.POINTER(pointer)]),
        (advapi32, "ConvertSidToStringSidW", boolean, [pointer, ctypes.POINTER(ctypes.c_wchar_p)]),
        (advapi32, "FreeSid", pointer, [pointer]),
        (advapi32, "GetNamedSecurityInfoW", dword,
         [ctypes.c_wchar_p, ctypes.c_int, dword] + [ctypes.POINTER(pointer)] * 5),
        (advapi32, "SetNamedSecurityInfoW", dword, [ctypes.c_wchar_p, ctypes.c_int, dword] + [pointer] * 4),
        (advapi32, "SetEntriesInAclW", dword,
         [dword, ctypes.POINTER(ExplicitAccess), pointer, ctypes.POINTER(pointer)]),
        (advapi32, "GetAclInformation", boolean, [pointer, pointer, dword, ctypes.c_int]),
        (advapi32, "GetAce", boolean, [pointer, dword, ctypes.POINTER(pointer)]),
        (advapi32, "InitializeAcl", boolean, [pointer, dword, dword]),
        (advapi32, "AddAccessAllowedAceEx", boolean, [pointer, dword, dword, dword, pointer]),
        (advapi32, "GetSecurityDescriptorControl", boolean,
         [pointer, ctypes.POINTER(ctypes.c_uint16), ctypes.POINTER(dword)]),
        (userenv, "CreateAppContainerProfile", ctypes.c_int32,
         [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, pointer, dword, ctypes.POINTER(pointer)]),
        (userenv, "DeleteAppContainerProfile", ctypes.c_int32, [ctypes.c_wchar_p]),
        (userenv, "DeriveAppContainerSidFromAppContainerName", ctypes.c_int32,
         [ctypes.c_wchar_p, ctypes.POINTER(pointer)]),
        (userenv, "GetAppContainerFolderPath", ctypes.c_int32,
         [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_wchar_p)]),
        (ole32, "CoTaskMemFree", None, [pointer]),
    ]
    for library, name, restype, argtypes in signatures:
        function = getattr(library, name)
        function.restype, function.argtypes = restype, argtypes

    class Api:
        pass

    api = Api()
    api.ctypes, api.kernel32, api.advapi32, api.userenv, api.ole32 = ctypes, kernel32, advapi32, userenv, ole32
    api.structs = {name: value for name, value in locals().items() if isinstance(value, type)}
    api.trusted = [_sid_from_string(api, text) for text in _TRUSTED_SIDS]
    api.broad = [_sid_from_string(api, text) for text in _BROAD_SIDS]
    api.user_sid, api.user_sid_buffer = _current_user_sid(api)
    _win32_api = api
    return api


def _sid_from_string(api, text):
    sid = api.ctypes.c_void_p()
    if not api.advapi32.ConvertStringSidToSidW(text, api.ctypes.byref(sid)):
        raise Refused(f"Windows cannot name the security identifier {text}")
    return sid.value


def _current_user_sid(api):
    """The current user's SID, copied into storage this process keeps."""
    ctypes = api.ctypes
    token = ctypes.c_void_p()
    if not api.advapi32.OpenProcessToken(api.kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise Refused("Windows cannot say who the current user is")
    try:
        size = ctypes.c_uint32()
        api.advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))  # TokenUser
        buffer = (ctypes.c_uint64 * ((size.value + 7) // 8))()
        if not api.advapi32.GetTokenInformation(token, 1, buffer, size.value, ctypes.byref(size)):
            raise Refused("Windows cannot say who the current user is")
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p)).contents.value
        length = api.advapi32.GetLengthSid(sid)
        kept = (ctypes.c_uint64 * ((length + 7) // 8))()
        ctypes.memmove(kept, sid, length)
        return ctypes.cast(kept, ctypes.c_void_p).value, kept
    finally:
        api.kernel32.CloseHandle(token)


def _is_sid(api, sid, known):
    return sid is not None and any(api.advapi32.EqualSid(sid, other) for other in known)


def _dacl(api, path):
    """A path's owner, DACL and the descriptor holding them, to LocalFree.

    A missing DACL grants everyone everything; callers refuse it rather than
    widen or quietly repair it."""
    ctypes = api.ctypes
    owner, dacl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    status = api.advapi32.GetNamedSecurityInfoW(
        str(path), 1, 0x00000001 | 0x00000004, ctypes.byref(owner), None, ctypes.byref(dacl), None,
        ctypes.byref(descriptor))  # SE_FILE_OBJECT, OWNER | DACL
    if status != 0:
        raise Refused(f"{path}: Windows cannot read who may use it (error {status})")
    return owner.value, dacl.value, descriptor.value


def _aces(api, dacl):
    """Each (type, mask, SID) a DACL grants. Only a plain allowed ACE is
    read; another kind is given as its type alone, for the caller to refuse."""
    ctypes = api.ctypes
    size = api.structs["AclSize"]()
    if not api.advapi32.GetAclInformation(dacl, ctypes.byref(size), ctypes.sizeof(size), 2):
        raise Refused("Windows cannot read a folder's access list")
    for index in range(size.ace_count):
        raw = ctypes.c_void_p()
        if not api.advapi32.GetAce(dacl, index, ctypes.byref(raw)):
            raise Refused("Windows cannot read a folder's access list")
        ace = ctypes.cast(raw, ctypes.POINTER(api.structs["AllowedAce"])).contents
        if ace.header.type != 0:  # ACCESS_ALLOWED_ACE_TYPE
            yield ace.header.type, 0, None
        else:
            yield 0, ace.mask, raw.value + ctypes.sizeof(api.structs["AceHeader"]) + 4


def _windows_private_folder(path, what):
    """The Windows reading of a private folder of this user: a folder, not a
    link to one, owned by the user or a trusted principal, whose access list
    grants its contents to nobody else. The recording is made user-only, so
    anything wider was not made by the recorder."""
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        raise Refused(f"{path} does not exist, so there is no {what}") from None
    if not stat.S_ISDIR(found.st_mode) or getattr(found, "st_file_attributes", 0) & _REPARSE_POINT:
        raise Refused(f"{path} is not a private folder of this user")
    api = _win32()
    owner, dacl, descriptor = _dacl(api, path)
    try:
        trusted = [api.user_sid, *api.trusted]
        private = dacl is not None and _is_sid(api, owner, trusted)
        if private:
            for kind, mask, sid in _aces(api, dacl):
                if kind == 1:  # a denied entry only narrows who may use it
                    continue
                if kind != 0:
                    private = False
                elif mask & _CONTENT_MASK and mask & ~_TRAVERSE_ONLY and not _is_sid(api, sid, trusted):
                    private = False
        if not private:
            raise Refused(f"{path} is not a private folder of this user")
    finally:
        api.kernel32.LocalFree(descriptor)


def _windows_user_only(path):
    """A protected access list granting the current user everything and
    nobody else anything: the creation mode 0700 of Windows. The parent is
    already private, so the moment between making the folder and this is
    reachable by nobody else."""
    api = _win32()
    ctypes = api.ctypes
    # An ACL header, and one allowed ACE: its header and mask, then the SID.
    size = 8 + 8 + api.advapi32.GetLengthSid(api.user_sid)
    acl = (ctypes.c_uint64 * ((size + 7) // 8))()
    if (not api.advapi32.InitializeAcl(acl, size, 2) or
            not api.advapi32.AddAccessAllowedAceEx(acl, 2, _INHERIT, _FILE_ALL_ACCESS, api.user_sid)):
        raise Refused(f"{path}: Windows cannot make it a folder of this user alone "
                      f"(error {ctypes.get_last_error()})")
    status = api.advapi32.SetNamedSecurityInfoW(
        str(path), 1, 0x00000004 | 0x80000000, None, None, acl, None)  # DACL, protected
    if status != 0:
        raise Refused(f"{path}: Windows cannot make it a folder of this user alone (error {status})")


@contextlib.contextmanager
def _windows_held(recording):
    """The recording's lock, shared: a recorder or a clear holds it
    exclusively, as LockFileExclusive in the recorder does, and either one
    keeps this from taking it."""
    api = _win32()
    ctypes = api.ctypes
    path = recording / LOCK
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        raise Refused(f"{recording} has no {LOCK}, so no recorder made it") from None
    if not stat.S_ISREG(found.st_mode) or getattr(found, "st_file_attributes", 0) & _REPARSE_POINT:
        raise Refused(f"{path} is not the lock a recorder made")
    handle = api.kernel32.CreateFileW(str(path), _GENERIC_READ, 0x00000007, None, 3, 0x00200000, None)
    # Shared for reading, writing and deletion, OPEN_EXISTING, and the link
    # itself rather than what it points at.
    if handle in (None, ctypes.c_void_p(-1).value):
        error = ctypes.get_last_error()
        if error in (2, 3):
            raise Refused(f"{recording} has no {LOCK}, so no recorder made it")
        raise Refused(f"{path}: Windows error {error}")
    overlapped = api.structs["Overlapped"]()
    try:
        if not api.kernel32.LockFileEx(handle, 0x00000001, 0, 0xFFFFFFFF, 0xFFFFFFFF, ctypes.byref(overlapped)):
            if ctypes.get_last_error() == 33:  # ERROR_LOCK_VIOLATION
                raise Refused("the recording is still being written or is being cleared; end the session first")
            raise Refused(f"{path}: Windows cannot lock it (error {ctypes.get_last_error()})")
        try:
            yield
        finally:
            api.kernel32.UnlockFileEx(handle, 0, 0xFFFFFFFF, 0xFFFFFFFF, ctypes.byref(overlapped))
    finally:
        api.kernel32.CloseHandle(handle)


def _edit_dacl(api, path, sid, mask, inheritance, mode):
    """Grants or revokes one SID's access to one path, leaving every other
    entry of its access list as it was, protected or not."""
    ctypes = api.ctypes
    _, dacl, descriptor = _dacl(api, path)
    try:
        if dacl is None:
            raise Refused(f"{path} may be used by everyone, so nothing is granted on it")
        control, revision = ctypes.c_uint16(), ctypes.c_uint32()
        protected = (api.advapi32.GetSecurityDescriptorControl(descriptor, ctypes.byref(control),
                                                               ctypes.byref(revision))
                     and control.value & 0x1000)  # SE_DACL_PROTECTED
        entry = api.structs["ExplicitAccess"]()
        entry.permissions, entry.mode, entry.inheritance = mask, mode, inheritance
        entry.trustee.form, entry.trustee.type, entry.trustee.name = 0, 0, sid  # a SID, of no named kind
        changed = ctypes.c_void_p()
        status = api.advapi32.SetEntriesInAclW(1, ctypes.byref(entry), dacl, ctypes.byref(changed))
        if status != 0:
            raise Refused(f"{path}: Windows cannot change who may use it (error {status})")
        try:
            flags = 0x00000004 | (0x80000000 if protected else 0)
            status = api.advapi32.SetNamedSecurityInfoW(str(path), 1, flags, None, None, changed.value, None)
            if status != 0:
                raise Refused(f"{path}: Windows cannot change who may use it (error {status})")
        finally:
            api.kernel32.LocalFree(changed.value)
    finally:
        api.kernel32.LocalFree(descriptor)


def _already_granted(api, path, sids, wanted):
    """Whether one of |sids| already holds every bit of |wanted| on |path|,
    so the sandbox needs no grant of its own there."""
    try:
        _, dacl, descriptor = _dacl(api, path)
    except Refused:
        return False
    try:
        return dacl is not None and any(
            kind == 0 and mask & wanted == wanted and _is_sid(api, sid, sids)
            for kind, mask, sid in _aces(api, dacl))
    except Refused:
        return False
    finally:
        api.kernel32.LocalFree(descriptor)


def _quoted_argument(argument):
    """One argument for a Windows command line, by the CommandLineToArgvW
    rules: quote only when needed, and double the backslashes that stand
    before a quote or the closing quote."""
    if argument and not any(letter in argument for letter in ' \t"'):
        return argument
    quoted, backslashes = ['"'], 0
    for letter in argument:
        if letter == "\\":
            backslashes += 1
            continue
        quoted.append("\\" * (backslashes * 2 + 1) if letter == '"' else "\\" * backslashes)
        backslashes = 0
        quoted.append(letter)
    quoted.append("\\" * (backslashes * 2) + '"')
    return "".join(quoted)


def _windows_check_appcontainer():
    """That this machine can make an AppContainer at all, asked before any
    folder is made, so that a refusal leaves none. A profile is created and
    deleted; the answer is kept for the rest of the call."""
    global _appcontainer_checked
    if _appcontainer_checked:
        return
    api = _win32()
    name = f"reb.replay.check.{os.urandom(8).hex()}"
    sid = api.ctypes.c_void_p()
    result = api.userenv.CreateAppContainerProfile(
        name, "REB recording replay", "Offline replay of a recording, with no capabilities", None, 0,
        api.ctypes.byref(sid))
    if result != 0 or not sid.value:
        raise Refused("this machine has no way to run the program without a network "
                      f"(AppContainer profile creation failed, HRESULT 0x{result & 0xFFFFFFFF:08x})")
    try:
        folder = _appcontainer_folder(api, sid.value)
    except Refused:
        folder = None
    api.userenv.DeleteAppContainerProfile(name)
    if folder and Path(folder).parent.name == name:
        _remove_tree(Path(folder).parent)
    api.advapi32.FreeSid(sid.value)
    _appcontainer_checked = True


def _appcontainer_folder(api, sid):
    ctypes = api.ctypes
    text = ctypes.c_wchar_p()
    if not api.advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        raise Refused("Windows cannot name the sandbox profile")
    try:
        folder = ctypes.c_wchar_p()
        result = api.userenv.GetAppContainerFolderPath(text.value, ctypes.byref(folder))
        if result != 0 or not folder.value:
            raise Refused(f"Windows cannot find the sandbox profile folder (HRESULT 0x{result & 0xFFFFFFFF:08x})")
        try:
            return folder.value
        finally:
            api.ole32.CoTaskMemFree(ctypes.cast(folder, ctypes.c_void_p).value)
    finally:
        api.kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p).value)


def _remove_tree(path):
    """A folder and what is in it, without following a link out of it. A
    junction is removed as a junction: what it points at is not this run's
    to delete, however the program left it."""
    stack = [(Path(path), False)]
    while stack:
        entry, emptied = stack.pop()
        try:
            found = os.lstat(entry)
        except OSError:
            continue
        if getattr(found, "st_file_attributes", 0) & _REPARSE_POINT or not stat.S_ISDIR(found.st_mode):
            try:
                os.rmdir(entry) if stat.S_ISDIR(found.st_mode) else os.unlink(entry)
            except OSError:
                pass
        elif emptied:
            try:
                os.rmdir(entry)
            except OSError:
                pass
        else:
            stack.append((entry, True))
            try:
                stack.extend((child, False) for child in entry.iterdir())
            except OSError:
                pass


class _WindowsProcess:
    """The program in its sandbox, with the face watched() asks of a process."""

    def __init__(self, sandbox):
        self.sandbox = sandbox

    def wait(self, timeout=None):
        api = _win32()
        milliseconds = 0xFFFFFFFF if timeout is None else max(int(timeout * 1000), 0)
        waited = api.kernel32.WaitForSingleObject(self.sandbox.process, milliseconds)
        if waited == 0x00000102:  # WAIT_TIMEOUT
            raise subprocess.TimeoutExpired(self.sandbox.command, timeout)
        code = api.ctypes.c_uint32()
        if waited != 0 or not api.kernel32.GetExitCodeProcess(self.sandbox.process, api.ctypes.byref(code)):
            raise OSError(api.ctypes.get_last_error(), "Windows cannot say how the program ended")
        return code.value

    def poll(self):
        try:
            return self.wait(0)
        except subprocess.TimeoutExpired:
            return None

    def kill(self):
        self.sandbox.terminate()

    def close(self):
        self.sandbox.cleanup()


class _WindowsSandbox:
    """One run's AppContainer, its grants and its Job Object.

    start() makes all three and starts the program suspended, puts it in the
    job, and only then lets it run: a failure at any step runs nothing, and
    cleanup() revokes the grants, deletes the profile and closes the job,
    whose closing kills whatever is left in it."""

    def __init__(self, command, recording, out):
        self.command, self.recording, self.out = command, recording, out
        self.program = Path(command[0])
        self.name = None
        self.sid = None
        self.job = None
        self.process = None
        self.granted = []
        self.cleaned = False

    def start(self, log, folder):
        try:
            self._profile()
            self._grants()
            self._job()
            self._launch(log, folder)
        except BaseException:
            self.cleanup()
            raise
        return _WindowsProcess(self)

    def _profile(self):
        api = _win32()
        for _ in range(3):
            self.name = f"reb.replay.v1.{os.urandom(8).hex()}"
            sid = api.ctypes.c_void_p()
            result = api.userenv.CreateAppContainerProfile(
                self.name, "REB recording replay", "Offline replay of a recording, with no capabilities",
                None, 0, api.ctypes.byref(sid))
            if result == 0 and sid.value:
                self.sid = sid.value
                return
            if result & 0xFFFFFFFF != 0x800700B7:  # not ERROR_ALREADY_EXISTS
                break
        raise Refused("this machine has no way to run the program without a network "
                      f"(AppContainer profile creation failed, HRESULT 0x{result & 0xFFFFFFFF:08x})")

    def _grant(self, path, mask, inheritance=0):
        _edit_dacl(_win32(), path, self.sid, mask, inheritance, 1)  # GRANT_ACCESS
        if path not in self.granted:
            self.granted.append(path)

    def _tree(self, root):
        """Every folder and file under |root|, itself included. A link among
        them is refused: granting it would grant what it points at."""
        found = [(root, True)]
        for parent, folders, files in os.walk(root, onerror=raise_it):
            for name in folders + files:
                path = Path(parent) / name
                entry = os.lstat(path)
                if getattr(entry, "st_file_attributes", 0) & _REPARSE_POINT:
                    raise Refused(f"{path} is a link, so the recording is not replayed through it")
                found.append((path, stat.S_ISDIR(entry.st_mode)))
        return found

    def _grants(self):
        api = _win32()
        # The folders above what the program may reach: traverse only, and
        # only where everyone cannot already pass, so the drive root and the
        # system folders are left alone.
        ancestors = {parent for target in (self.program, self.recording, self.out) for parent in target.parents}
        for ancestor in sorted(ancestors - {self.recording, self.out},
                               key=lambda path: (len(path.parts), str(path))):
            if _already_granted(api, ancestor, api.broad, _FILE_TRAVERSE):
                continue
            self._grant(ancestor, _FILE_TRAVERSE)
        # The program itself, and V8's data beside it. A program installed
        # for everyone already grants this and may not be the user's to
        # change; one among the user's files is granted for the run alone.
        # What else stands beside it is not granted, as on macOS.
        for path, mask in [(self.program, _GENERIC_READ | _GENERIC_EXECUTE),
                           *((self.program.with_name(name), _GENERIC_READ) for name in PROGRAM_DATA)]:
            try:
                entry = os.lstat(path)
            except FileNotFoundError:
                continue
            if getattr(entry, "st_file_attributes", 0) & _REPARSE_POINT:
                continue
            try:
                self._grant(path, mask)
            except Refused:
                if not _already_granted(api, path, api.broad, mask):
                    raise
        # The recording, read only, every file of it: an inheritable grant
        # on the folder alone does not reach the files already in it.
        for path, folder in self._tree(self.recording):
            self._grant(path, _GENERIC_READ | (_FILE_TRAVERSE if folder else 0), _INHERIT if folder else 0)
        # Its own folder, to read and write and clear out, but not to remove
        # itself: that needs the folder above it, which is traverse only.
        for path, folder in self._tree(self.out):
            mask = _GENERIC_READ | _GENERIC_WRITE | (_FILE_TRAVERSE | _FILE_DELETE_CHILD if folder else 0)
            self._grant(path, mask, _INHERIT if folder else 0)

    def _job(self):
        api = _win32()
        ctypes = api.ctypes
        self.job = api.kernel32.CreateJobObjectW(None, None)
        if not self.job:
            raise Refused(f"Windows cannot make a job for the program (error {ctypes.get_last_error()})")
        limits = api.structs["ExtendedJobLimits"]()
        # Killed when the job closes, one process at most, and no error
        # dialog holding a failed program open. No memory limit but V8's
        # own, as SAFETY.md says; the time and disk bounds are watched.
        limits.basic.flags = 0x00002000 | 0x00000008 | 0x00000400
        limits.basic.active_processes = 1
        ui = api.structs["UiRestrictions"](0xFF)
        if (not api.kernel32.SetInformationJobObject(self.job, 9, ctypes.byref(limits), ctypes.sizeof(limits)) or
                not api.kernel32.SetInformationJobObject(self.job, 4, ctypes.byref(ui), ctypes.sizeof(ui))):
            raise Refused(f"Windows cannot bound the program's job (error {ctypes.get_last_error()})")

    def _environment(self, local_app_data):
        """Nothing of this process: the four variables Windows itself sets
        for an AppContainer. They are pointed at the run's own folder, but
        Windows replaces LOCALAPPDATA, TEMP and TMP with the profile folder
        for an AppContainer whatever the block says (observed on
        windows-latest), so that folder is the one other place the program
        can write, and it is deleted with the profile."""
        values = [("LOCALAPPDATA", str(local_app_data)),
                  ("SystemRoot", os.environ.get("SystemRoot") or r"C:\Windows"),
                  ("TEMP", str(self.out)), ("TMP", str(self.out))]
        return "".join(f"{name}={value}\0" for name, value in values) + "\0"

    def _profile_folder(self):
        return _appcontainer_folder(_win32(), self.sid)

    def _launch(self, log, folder):
        api = _win32()
        ctypes = api.ctypes
        import msvcrt

        # No input, and the log for both outputs. These two handles, and no
        # other, are inherited: the handle list is the Windows reading of
        # handing the program no open file of this process.
        attributes = api.structs["SecurityAttributes"](ctypes.sizeof(api.structs["SecurityAttributes"]), None, 1)
        nothing = api.kernel32.CreateFileW("NUL", _GENERIC_READ, 0x00000003, ctypes.byref(attributes), 3, 0, None)
        if nothing in (None, ctypes.c_void_p(-1).value):
            raise OSError(ctypes.get_last_error(), "Windows cannot give the program no input")
        log_handle = msvcrt.get_osfhandle(log.fileno())
        try:
            if not api.kernel32.SetHandleInformation(log_handle, 0x00000001, 0x00000001):
                raise OSError(ctypes.get_last_error(), "Windows cannot hand the program its log")
            try:
                self._create(nothing, log_handle, folder)
            finally:
                api.kernel32.SetHandleInformation(log_handle, 0x00000001, 0)
        finally:
            api.kernel32.CloseHandle(nothing)

    def _create(self, nothing, log_handle, folder):
        api = _win32()
        ctypes = api.ctypes
        # Zero capabilities, exactly the two handles, no child processes, and
        # the mitigation policy above.
        capabilities = api.structs["SecurityCapabilities"](self.sid, None, 0, 0)
        handles = (ctypes.c_void_p * 2)(nothing, log_handle)
        child_policy = ctypes.c_uint32(1)  # PROCESS_CREATION_CHILD_PROCESS_RESTRICTED
        mitigation = ctypes.c_uint64(_MITIGATION_POLICY)
        given = [(0x00020009, ctypes.byref(capabilities), ctypes.sizeof(capabilities)),
                 (0x00020002, handles, ctypes.sizeof(handles)),
                 (0x0002000E, ctypes.byref(child_policy), ctypes.sizeof(child_policy)),
                 (0x00020007, ctypes.byref(mitigation), ctypes.sizeof(mitigation))]
        size = ctypes.c_size_t()
        api.kernel32.InitializeProcThreadAttributeList(None, len(given), 0, ctypes.byref(size))
        if not size.value:
            raise OSError(ctypes.get_last_error(), "Windows cannot describe the sandbox")
        storage = (ctypes.c_uint64 * ((size.value + 7) // 8))()
        listing = ctypes.cast(storage, ctypes.c_void_p).value
        if not api.kernel32.InitializeProcThreadAttributeList(listing, len(given), 0, ctypes.byref(size)):
            raise OSError(ctypes.get_last_error(), "Windows cannot describe the sandbox")
        try:
            for attribute, value, length in given:
                if not api.kernel32.UpdateProcThreadAttribute(listing, 0, attribute, value, length, None, None):
                    raise OSError(ctypes.get_last_error(), "Windows cannot describe the sandbox")
            startup = api.structs["StartupInfoEx"]()
            startup.startup.cb = ctypes.sizeof(startup)
            startup.startup.flags = 0x00000100  # STARTF_USESTDHANDLES
            startup.startup.stdin = nothing
            startup.startup.stdout = log_handle
            startup.startup.stderr = log_handle
            startup.attributes = listing
            # An explicit environment without LOCALAPPDATA is refused for an
            # AppContainer (ERROR_ENVVAR_NOT_FOUND), so it is always present:
            # pointed at the run's folder first, and only that refusal moves
            # it to the profile folder Windows keeps in any case.
            for local_app_data in (folder, None):
                line = ctypes.create_unicode_buffer(" ".join(_quoted_argument(part) for part in self.command))
                environment = ctypes.create_unicode_buffer(
                    self._environment(local_app_data or self._profile_folder()))
                made = api.structs["ProcessInformation"]()
                created = api.kernel32.CreateProcessW(
                    str(self.program), line, None, None, 1,
                    # Suspended, so the job holds it before any of it runs;
                    # detached, because a new console would need a child
                    # process the policy above forbids.
                    0x00000004 | 0x00080000 | 0x00000008 | 0x00000400,
                    environment, str(folder), ctypes.byref(startup), ctypes.byref(made))
                if created:
                    break
                error = ctypes.get_last_error()
                if error != 203 or local_app_data is None:  # ERROR_ENVVAR_NOT_FOUND
                    raise OSError(error, f"Windows cannot start the program in its sandbox (error {error})")
            self.process = made.process
            try:
                if not api.kernel32.AssignProcessToJobObject(self.job, self.process):
                    error = ctypes.get_last_error()
                    api.kernel32.TerminateProcess(self.process, 1)
                    raise OSError(error, f"Windows cannot put the program in its job (error {error})")
                if api.kernel32.ResumeThread(made.thread) == 0xFFFFFFFF:
                    error = ctypes.get_last_error()
                    self.terminate()
                    raise OSError(error, f"Windows cannot start the program (error {error})")
            finally:
                api.kernel32.CloseHandle(made.thread)
        finally:
            api.kernel32.DeleteProcThreadAttributeList(listing)

    def terminate(self):
        api = _win32()
        if self.job:
            api.kernel32.TerminateJobObject(self.job, 1)
        if self.process:
            api.kernel32.TerminateProcess(self.process, 1)

    def cleanup(self):
        if self.cleaned:
            return
        self.cleaned = True
        api = _win32()
        if self.process:
            self.terminate()
            api.kernel32.WaitForSingleObject(self.process, 0xFFFFFFFF)
            api.kernel32.CloseHandle(self.process)
            self.process = None
        if self.job:
            api.kernel32.CloseHandle(self.job)  # kill-on-close: nothing is left in it
            self.job = None
        # The grants go back, in the reverse order they were made. One that
        # cannot be revoked names this run's SID alone, which no later
        # process holds once the profile is deleted, and is said out loud.
        for path in reversed(self.granted):
            try:
                _edit_dacl(api, path, self.sid, 0, 0, 4)  # REVOKE_ACCESS
            except Refused as why:
                print(f"the sandbox grant on {path} could not be revoked: {why}", file=sys.stderr)
        self.granted = []
        if self.name:
            try:
                folder = _appcontainer_folder(api, self.sid) if self.sid else None
            except Refused:
                folder = None
            api.userenv.DeleteAppContainerProfile(self.name)
            if folder and Path(folder).parent.name == self.name:
                _remove_tree(Path(folder).parent)
            self.name = None
        if self.sid:
            api.advapi32.FreeSid(self.sid)
            self.sid = None


def _windows_hold_folder(folder):
    """The run's folder, held so that neither it nor its name can be removed
    or renamed while what the program left is read from it. Its contents may
    still change: the program writes there."""
    api = _win32()
    handle = api.kernel32.CreateFileW(
        str(folder), _FILE_READ_ATTRIBUTES, 0x00000003, None, 3, 0x02000000 | 0x00200000, None)
    # Shared for reading and writing, not deletion; a folder needs
    # FILE_FLAG_BACKUP_SEMANTICS to be opened at all.
    if handle in (None, api.ctypes.c_void_p(-1).value):
        raise OSError(api.ctypes.get_last_error(), f"Windows cannot hold {folder}")
    return handle


def _windows_owner_handle(owner):
    """Whether the process that asked for the replay is gone. A parent's
    death does not change a Windows process's parent, so the owner itself
    is watched, by a handle that is signalled when it ends."""
    api = _win32()
    return api.kernel32.OpenProcess(_SYNCHRONIZE, 0, owner) or None


def digest(path):
    with open(path, "rb") as file:
        return hashlib.sha256(file.read()).hexdigest()


def input_bytes(path):
    """A small input file, unpacked."""
    with (gzip.open if path.suffix == ".gz" else open)(path, "rb") as file:
        data = file.read(MOST_INPUT + 1)
    if len(data) > MOST_INPUT:
        raise Refused(f"{path} is larger than {MOST_INPUT // MIB} MiB")
    return data


def global_named(data, path):
    """Which global a dump of tools/global-shape is of."""
    try:
        name = json.loads(data)["exposure"]["global"]
        if isinstance(name, str):
            return name
    except (ValueError, KeyError, TypeError, RecursionError):
        pass
    raise Refused(f"{path} is no dump of tools/global-shape/collect.mjs: it does not say which global it is of")


class Values:
    """The recipe of --values, and what the replays say about it."""

    def __init__(self, places, replay_values, vm_states):
        self.places, self.found = places, set()
        self.replay_values, self.vm_states = replay_values, vm_states

    @classmethod
    def of(cls, path, data):
        # A Python started with -I does not look beside this file by itself.
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        try:
            import replay_values
            import vm_states
        except ImportError as why:
            # The app has this file alone. It only follows dispatchers, and reads
            # states.bin and replay.json itself.
            if cls.only_follows(data):
                return None
            raise Refused(f"what the recipe names cannot be written: {why}") from None
        try:
            return cls(replay_values.read_recipe(data), replay_values, vm_states)
        except replay_values.Wrong as why:
            raise Refused(f"{path} is no recipe: {why}") from None

    @staticmethod
    def only_follows(data):
        try:
            recipe = json.loads(data)
            return all("follow" in place for kind in ("javascript", "wasm") for place in recipe.get(kind, []))
        except (ValueError, TypeError, AttributeError, RecursionError):
            return False

    def write(self, folder, report, seconds):
        """Makes values.jsonl of the states that the program left in its folder. Gives
        how many it holds and why no more, or None where no place names anything."""
        until = time.monotonic() + seconds
        if all(place.follows for place in self.places):
            return None
        written, size, looked, cut = -1, 0, 0, None  # the first line is no state
        try:
            source = _open_left(folder, "states.bin")
            with open(source, "rb") as file:
                with open(_create_left(folder, "values.jsonl"), "wb") as out:
                    try:
                        states = self.vm_states.States(self.replay_values.opened(file))
                        for line in self.replay_values.Lines(self.places, states, report):
                            data = line.encode()
                            size += len(data)
                            if size - looked >= LOOK_AT_DISK:
                                looked = size
                                if _free_disk(folder, out) < RESERVE:
                                    cut = f"less than {RESERVE // MIB} MiB of disk was free"
                            if size > MOST_VALUES:
                                cut = f"it would be larger than {MOST_VALUES // MIB} MiB"
                            if time.monotonic() > until:
                                cut = f"writing it took longer than {seconds} seconds"
                            if cut is not None:
                                break
                            out.write(data)
                            written += 1
                        if cut is None and states.ended is None:
                            cut = "the replay was stopped, and what it read last is missing"
                    except (OSError, ValueError, MemoryError, RecursionError) as why:
                        cut = f"states.bin: {why}"
                    if cut is not None:
                        out.write(self.replay_values.cut(max(written, 0), cut).encode())
        except OSError as why:
            cut = str(why)
        return {"states": max(written, 0), "cut": cut}

    def told(self, report, made, every):
        """A line for each place, or for each that this replay came to unless |every|."""
        lines, states = [], 0
        for at, (place, one) in enumerate(zip(self.places, self.replay_values.answers(self.places, report))):
            if one["copies"]:
                self.found.add(at)
            if one["copies"] is None or not one["copies"] and not every:
                continue
            of = "script" if place.language == "javascript" else "module"
            if one["states"]:
                said = f"{one['states']} state{'s' if one['states'] != 1 else ''}, read at offset {one['offset']}"
                if one["offset"] != one["asked"]:
                    said += f" for the choice at {one['asked']}"
                if one["copies"] != 1:
                    said += f", in {one['copies']} copies of the {of}"
            elif one["copies"]:
                said = "no state: " + ("the replay did not come to it" if one["found"] else "it cannot be read")
            else:
                said = f"no state: this replay had no {of} with its SHA-256"
            if one["left_out"]:
                said += f", {one['left_out']} value{'s' if one['left_out'] != 1 else ''} left out"
            if one["problem"]:
                said += f". {one['problem']}"
            states += one["states"] or 0
            lines.append(f"  place {at} ({place.language}): {said}")
        agreed = self.replay_values.agreed(report)
        if states > agreed:
            after = ("the page read what the recording does not say" if report.get("verdict") == "matched_incomplete"
                     else "the last thing that agreed")
            lines.append(f"  {states - agreed} of the {states} states come after {after}; "
                         "they say `\"agreed\": false`")
        if made is not None and made["cut"] is not None:
            lines.append(f"  values.jsonl holds {made['states']} states and is not whole: {made['cut']}")
        return printable("".join("\n" + line for line in lines))

    def missed(self):
        """The places that no stream had."""
        return [str(at) for at in range(len(self.places)) if at not in self.found]


# The folder a run left its files in is held by descriptor where the system
# has those, and by path and a held handle on Windows, where a descriptor
# cannot name a folder for the calls below. Either way nothing the program
# left is followed: a link where a file is expected is refused, not opened.
def _open_left(folder, name):
    if WINDOWS:
        found = os.lstat(folder / name)
        if not stat.S_ISREG(found.st_mode) or getattr(found, "st_file_attributes", 0) & _REPARSE_POINT:
            raise OSError(f"{name} is no regular file")
        return os.open(folder / name, os.O_RDONLY | os.O_BINARY)
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise OSError(f"{name} is no regular file")
    return descriptor


def _create_left(folder, name):
    if WINDOWS:
        return os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY, 0o600)
    return os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)


def _free_disk(folder, out):
    if WINDOWS:
        return shutil.disk_usage(folder).free
    disk = os.fstatvfs(out.fileno())
    return disk.f_bavail * disk.f_frsize


def new_folder(replays):
    try:
        replays.mkdir(mode=0o700)
        made = True
    except FileExistsError:
        made = False
    if WINDOWS and made:
        try:
            _windows_user_only(replays)
        except Refused:
            replays.rmdir()
            raise
    private_folder(replays, "place for a replay")
    number = max((int(entry.name) for entry in replays.iterdir() if entry.name.isdecimal()), default=0) + 1
    while True:
        try:
            (replays / str(number)).mkdir(mode=0o700)
            if WINDOWS:
                try:
                    _windows_user_only(replays / str(number))
                except Refused:
                    (replays / str(number)).rmdir()
                    raise
            return replays / str(number)
        except FileExistsError:
            number += 1


def write_new(path, data, folder=None):
    if folder is not None:
        descriptor = _create_left(folder, path)
    elif WINDOWS:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY, 0o600)
    else:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with open(descriptor, "wb") as file:
        file.write(data)


# What the program left in its folder is its word, not ours: recorded code that
# got out of V8 could put a link to a file the sandbox keeps from it, or a FIFO,
# where a file is expected. Nothing is followed or waited for.
def left_behind(folder, name):
    """A regular file of the run's folder."""
    with open(_open_left(folder, name), "rb") as file:
        data = file.read(MOST_REPORT + 1)
    if len(data) > MOST_REPORT:
        raise OSError(f"{name} is larger than {MOST_REPORT // MIB} MiB")
    return data


def tail(log, most):
    """The end of the log, read from the descriptor it was written through."""
    log.seek(max(os.fstat(log.fileno()).st_size - most, 0))
    return log.read(most).decode(errors="replace").strip()


def recorded_bytes(recording, stream):
    return sum(path.stat().st_size for path in (recording / "streams" / str(stream)).glob("*.rebr"))


def recorded_sources(recording, stream):
    """The digest of the sources of the browser that made the recording: the high half
    of the third word of the stream_begin record. 0 when it wrote none."""
    try:
        with open(recording / "streams" / str(stream) / "0.rebr", "rb") as file:
            begin = struct.unpack("<4Q", file.read(64 + 4 * 8)[64:])
    except (OSError, struct.error):
        return 0
    return begin[3] >> 32 if begin[0] >> 48 == 0x8104 else 0


def streams_of(recording):
    """The number of each stream there is, with the kind of its thread where the
    recorder's manifest has it. The folders count: a recorder that was killed left
    no manifest."""
    kinds = {}
    try:
        with open(recording / "manifest.json", "rb") as file:
            for stream in json.loads(file.read(MOST_INPUT))["streams"]:
                kinds[stream["stream"]] = stream.get("thread_kind")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        pass
    try:
        found = sorted(int(entry.name) for entry in (recording / "streams").iterdir() if entry.name.isdecimal())
    except OSError:
        found = []
    return {number: kinds.get(number) for number in found}


def printable(text):
    """What a program that ran recorded code says, without what moves a terminal."""
    return "".join(letter if letter == "\n" or letter.isprintable() else " " for letter in text)


def only_files(folder):
    """Whether the replayed recording is made of its own files alone. The backend
    reads them, so a link to a file the sandbox keeps from the program must not be
    among them. The program has ended, so nothing changes them after this."""
    recording = Path(folder) / "recording"
    if not os.path.lexists(recording):
        return True  # A replay that was refused at once wrote none.
    try:
        if not stat.S_ISDIR(os.lstat(recording).st_mode) or _is_link(os.lstat(recording)):
            return False
        for parent, folders, files in os.walk(recording, onerror=raise_it):
            if any(not stat.S_ISDIR(os.lstat(os.path.join(parent, name)).st_mode) or
                   _is_link(os.lstat(os.path.join(parent, name))) for name in folders):
                return False
            for name in files:
                found = os.lstat(os.path.join(parent, name))
                if not stat.S_ISREG(found.st_mode) or found.st_nlink != 1 or _is_link(found):
                    return False
    except OSError:
        return False
    return True


def _is_link(found):
    return bool(getattr(found, "st_file_attributes", 0) & _REPARSE_POINT) if WINDOWS else False


def raise_it(error):
    raise error


def watched(run, log, folder, seconds, owner=None):
    """Runs the program to its end: (its exit code, why it was stopped)."""
    # The page's own code is what runs, so it gets nothing of this process: no
    # variable, no input, no open file. On Windows the sandbox that isolated()
    # made starts it, with the same bounds watched here.
    if isinstance(run, list):
        program = subprocess.Popen(run, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                   env={"PATH": "/usr/bin:/bin"}, cwd=folder)
    else:
        program = run.start(log, folder)
    # On Windows a parent's death changes no parent, so the owner is watched
    # itself; an owner that cannot be opened is already gone.
    owner_handle = _windows_owner_handle(owner) if WINDOWS and owner is not None else None
    until = time.monotonic() + seconds
    try:
        while True:
            try:
                return program.wait(LOOK_EVERY), None
            except subprocess.TimeoutExpired:
                if owner is not None and _owner_gone(owner, owner_handle):
                    return None, "stopped when the program that asked for it was gone"
                if time.monotonic() > until:
                    return None, f"stopped after {seconds} seconds"
                if shutil.disk_usage(folder).free < RESERVE:
                    return None, f"stopped when less than {RESERVE // MIB} MiB of disk was free"
    finally:
        try:
            if program.poll() is None:
                program.kill()
                program.wait()
        finally:
            if owner_handle:
                _win32().kernel32.CloseHandle(owner_handle)
            close = getattr(program, "close", None)
            if close is not None:
                close()


def _owner_gone(owner, owner_handle):
    if not WINDOWS:
        return os.getppid() != owner
    if owner_handle is None:
        return True
    return _win32().kernel32.WaitForSingleObject(owner_handle, 0) == 0


def stored_words(recording):
    """The words of each stream as its chunk files hold them, 64 bytes of header each."""
    words = {}
    for chunk in (recording / "streams").glob("*/*.rebr"):
        words[chunk.parent.name] = words.get(chunk.parent.name, 0) + max(chunk.stat().st_size - 64, 0) // 8
    return words


def browser_reasons(session):
    """What the browser said of its dealings with the recorder, as the end of the
    session's verification kept it: step 1 of "Complete" in the protocol asks for
    it, and the recording's folder does not hold it. A report of another session,
    or of other words than are stored, says nothing about this recording."""
    recording = session / "recording"
    try:
        with open(session / "recording-verification.json", "rb") as file:
            report = json.loads(file.read(MOST_REPORT))
        said = report["browser_reasons"]
        if not isinstance(said, list):
            raise ValueError
        checked = {str(stream["stream"]): stream["words"] for stream in report["streams"]}
        with open(recording / "manifest.json", "rb") as file:
            made_by = json.loads(file.read(MOST_INPUT))["session_id"]
        if report["session_id"] != made_by or checked != stored_words(recording):
            return ["step 1: the session's verification report is of another recording, "
                    "so what the browser said of the recorder is unknown"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return ["step 1: the session has no verification report to say how the browser fared with the recorder"]
    return [f"step 1: {str(reason)[:MOST_REASON]}" for reason in said[:MOST_REASONS]]


class Run:
    """What every replay of one call of this tool has in common."""

    def __init__(self, options):
        self.options = options
        self.session = options.session.resolve()
        self.recording = self.session / "recording"
        self.program = options.program.resolve()
        if not self.program.is_file() or not os.access(self.program, os.X_OK):
            raise Refused(f"{self.program} is no program")
        private_folder(self.recording, "recording in this session")
        self.recipe = None if options.values is None else input_bytes(options.values)
        self.values = None if self.recipe is None else Values.of(options.values, self.recipe)
        self.globals = {}
        for path in [getattr(options, "global"), *options.worker_global]:
            if path is None:
                continue
            data = input_bytes(path)
            name = global_named(data, path)
            if name in self.globals:
                raise Refused(f"two dumps of {name} were given, and only one can be right")
            self.globals[name] = data
        self.program_sha256 = digest(self.program)
        # Asked for before any stream, because the answer is the same for each, and
        # before a folder is made, so that a refusal leaves none.
        isolated([str(self.program)], self.recording, self.session)

    def global_for(self, kind):
        """The dump of the global the thread had, or None when no dump was given."""
        if not self.globals:
            return None
        # Without the recorder's manifest nothing says what the thread was. A page's
        # own thread is the likely one, and a replay with another global says so.
        name, file = GLOBALS.get(kind if kind in THREADS else 1, (None, None))
        if name in self.globals:
            return self.globals[name]
        thread = THREADS.get(kind, "thread of unknown kind")
        if name is None:
            raise Refused(f"it is the thread of a {thread} other than an audio one, and no dump can be made of its global")
        raise Refused(f"it is the thread of a {thread}, and none of the dumps given is of {name}. "
                      f"`node tools/global-shape/collect.mjs --page full --constants` leaves one as {file}; pass it with "
                      f"{'--global' if name == 'Window' else '--worker-global'}")

    def inputs_for(self, kind):
        """The global the thread had, and the recipe."""
        chosen = {"global": self.global_for(kind), "values": self.recipe}
        return {name: data for name, data in chosen.items() if data is not None}

    def command(self, stream, inputs, folder):
        command = [str(self.program), "--recording", str(self.recording), "--out", str(folder),
                   "--isolated-by-launcher", "yes", "--stream", str(stream)]
        for name in inputs:
            command += [f"--{name}", str(folder / f"input-{name}.json")]
        if self.options.v8_flags:
            command += ["--v8-flags", self.options.v8_flags]
        for reason in browser_reasons(self.session):
            command += ["--recording-lacks", reason]
        return command

    def replay(self, stream, kind):
        """Replays one stream into a folder of its own: (exit code, what the program
        says, how it was isolated, the folder when it is kept)."""
        inputs = self.inputs_for(kind)
        needed = recorded_bytes(self.recording, stream) + RESERVE
        if shutil.disk_usage(self.session).free < needed:
            raise Refused(f"a replay needs {needed // MIB} MiB of free disk, its reserve included")
        folder = new_folder(self.session / FOLDER)
        kept = not self.options.discard_failed
        try:
            if self.options.owner_pid is not None:
                # Whoever waits for this can then remove it when this is killed.
                print(folder, flush=True)
            for name, data in inputs.items():
                write_new(folder / f"input-{name}.json", data)
            code, said, isolation = self.run(stream, kind, inputs, folder)
            kept = kept or code not in (FAILED, CANNOT_START, REFUSED)
        finally:
            # After an interrupt too: what was asked to stop has no verdict.
            if not kept:
                if WINDOWS:
                    _remove_tree(folder)
                else:
                    shutil.rmtree(folder, ignore_errors=True)
        return code, said, isolation, folder if kept else None

    def run(self, stream, kind, inputs, folder):
        run, isolation = isolated(self.command(stream, inputs, folder), self.recording, folder)
        began = time.time()
        # The folder is held from before the program runs, so that what is read
        # and written afterwards stays in it whatever the program does to its name.
        held_handle = _windows_hold_folder(folder) if WINDOWS else None
        held_folder = folder if WINDOWS else os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with open(folder / "program.log", "x+b") as log:
                code, problem = watched(run, log, folder, self.options.seconds, self.options.owner_pid)
                said = printable(tail(log, MOST_LOG))
            verdict, report = VERDICTS.get(code), {}
            if verdict is not None:
                try:
                    report = json.loads(left_behind(held_folder, "replay.json"))
                    told = report["verdict"]
                except (OSError, ValueError, KeyError, TypeError, RecursionError):
                    report, told = {}, None
                if told != verdict:
                    verdict, problem = None, "the program's report and its exit code are not the same answer"
                elif not only_files(folder):
                    verdict, problem = None, "the program left something else than files in its recording"
            elif problem is None:
                problem = f"the program ended with {code}: {said[-2000:]}"
            if verdict is None:
                report = {}
            made = None if self.values is None else self.values.write(held_folder, report, self.options.seconds)
            manifest = self.recording / "manifest.json"
            # A program that knows the digest has compared the two, and says so itself.
            if verdict in ("left", "refused") and "sources" not in report and recorded_sources(self.recording, stream):
                report["why"] = f"{report.get('why')}; {OLDER}"
                said += f"\n  {OLDER}"
            word, why, place = (report.get(name) for name in ("word", "why", "place"))
            write_new("run.json", (json.dumps({
                "schema": "reb-recording-replay-run-v1",
                "derived": True,
                "produced_by": "a replay of this session's recording; nothing here was captured from a page",
                "verdict": verdict or "failed",
                "problem": problem,
                # Up to this word of the recorded stream the two runs are the same.
                "word": word if type(word) is int and word >= 0 else None,
                "why": why[:MOST_WHY] if isinstance(why, str) else None,
                "place": place[:MOST_WHY] if isinstance(place, str) else None,
                "ended_by": report.get("ended_by") if report.get("ended_by") in ENDINGS else None,
                "exit_code": code,
                "stream": stream,
                "thread_kind": kind,
                "began": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(began)),
                "seconds": round(time.time() - began, 1),
                "isolation": isolation,
                "program": {"sha256": self.program_sha256},
                "recording_manifest_sha256": digest(manifest) if manifest.is_file() else None,
                "inputs": {name: {"sha256": hashlib.sha256(data).hexdigest()} for name, data in inputs.items()},
                "v8_flags": self.options.v8_flags,
                # Of values.jsonl: its states, and why it does not hold them all.
                "values": made,
            }, indent=1) + "\n").encode(), held_folder)
        finally:
            if WINDOWS:
                _win32().kernel32.CloseHandle(held_handle)
            else:
                os.close(held_folder)
        if verdict is None:
            code, said = CANNOT_START if code == CANNOT_START else FAILED, f"The replay failed: {problem}"
        if self.values is not None:
            said += self.values.told(report, made, self.options.stream is not None)
        return code, said, isolation


def replay(options):
    run = Run(options)
    with held(run.recording):
        streams = streams_of(run.recording)
        if options.stream is None and streams:
            return replay_all(run, streams)
        if options.stream not in streams:
            raise Refused(f"the recording has no stream {options.stream}: it has "
                          f"{', '.join(map(str, streams))}" if streams else "the recording has no stream")
        code, said, isolation, folder = run.replay(options.stream, streams[options.stream])
    print(f"{said}\nisolation: {isolation}")
    if folder:
        print(folder)
    return code


def replay_all(run, streams):
    """One replay for each stream, whatever became of the one before."""
    codes, isolation = [], "nothing ran"
    for stream, kind in streams.items():
        try:
            code, said, isolation, folder = run.replay(stream, kind)
        except (Refused, OSError) as why:
            code, said, folder = CANNOT_START, f"Nothing was replayed: {why}", None
        codes.append(code)
        print(f"stream {stream} ({THREADS.get(kind, 'thread of unknown kind')}): {said}", flush=True)
        if folder:
            print(f"  {folder}", flush=True)
    if run.values is not None and run.values.missed():
        print(f"no stream had a script or module for place {', '.join(run.values.missed())} of the recipe")
    count = {name: codes.count(code) for code, name in [*VERDICTS.items(), (FAILED, "failed"), (CANNOT_START, "not run")]}
    print(f"isolation: {isolation}")
    print(f"{len(codes)} stream{'s' if len(codes) != 1 else ''}: "
          + ", ".join(f"{number} {name}" for name, number in count.items() if number))
    return min(codes, key=WORST_FIRST.index)


def positive(text):
    number = int(text)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be above 0")
    return number


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--session", type=Path, required=True)
    parser.add_argument("--program", type=Path, required=True)
    parser.add_argument("--confirm-offline-execution", action="store_true")
    parser.add_argument("--stream", type=positive)
    parser.add_argument("--global", type=Path)
    parser.add_argument("--worker-global", type=Path, action="append", default=[])
    parser.add_argument("--values", type=Path)
    parser.add_argument("--v8-flags")
    parser.add_argument("--seconds", type=positive, default=3600)
    parser.add_argument("--owner-pid", type=positive)
    parser.add_argument("--discard-failed", action="store_true")
    options = parser.parse_args(arguments)
    os.umask(0o077)
    try:
        if not options.confirm_offline_execution:
            raise Refused("a replay runs the page's recorded code again on this machine. Pass "
                          "--confirm-offline-execution when the session's authorization covers that")
        return replay(options)
    except (Refused, OSError, EOFError) as why:
        print(f"Nothing was replayed: {why}", file=sys.stderr)
        return CANNOT_START


if __name__ == "__main__":
    sys.exit(main())
