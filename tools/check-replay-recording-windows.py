#!/usr/bin/env python3
"""Checks the Windows sandbox of tools/replay-recording.py.

The stand-in for reb-replay is a small native program, as the real one is.
Loose, it reaches a loopback server, reads a file of the user's, writes
outside its folder and starts a child, so the checks below say something
about the tool. Through the tool it must do none of that: the AppContainer
has zero capabilities, so no network, loopback included; its grants are the
program, V8's data beside it, the recording and its own folder to read, and
its own folder to write; and the Job Object and the child-process policy
leave it one process with no children. The grants and the throwaway profile
must be gone after the run, a recording still being written or readable by
everyone must be refused, and the time and owner bounds must end a run as
they do on the other platforms.
"""
import ctypes
import gzip
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/replay-recording.py"

STAND_IN = r"""
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static const char* option(int argc, char** argv, const char* name) {
  for (int at = 1; at + 1 < argc; ++at) if (!strcmp(argv[at], name)) return argv[at + 1];
  return "";
}
static int readable(const char* path) {
  FILE* file = fopen(path, "rb");
  if (!file) return 0;
  fclose(file);
  return 1;
}
static int same_path(const char* left, const char* right) {
  return left && right && !_stricmp(left, right);
}
int main(int argc, char** argv) {
  char path[4096], line[256] = "matched", secret[4096] = "";
  int code = 0, port = 0;
  const char* recording = option(argc, argv, "--recording");
  const char* out = option(argc, argv, "--out");
  /* What to do stands in the recording: verdict, exit code, port to call,
     and the file of the user's to try to read. */
  snprintf(path, sizeof path, "%s\\script", recording);
  FILE* script = fopen(path, "r");
  if (!script || fscanf(script, "%255s %d %d", line, &code, &port) != 3) return 2;
  fclose(script);
  snprintf(path, sizeof path, "%s\\secret-path", recording);
  FILE* named = fopen(path, "r");
  if (named) {
    if (fgets(secret, sizeof secret, named)) secret[strcspn(secret, "\r\n")] = 0;
    fclose(named);
  }
  if (!strcmp(line, "sleep")) Sleep(60000);
  WSADATA data;
  int called = -1;
  if (WSAStartup(MAKEWORD(2, 2), &data) == 0) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to = {0};
    to.sin_family = AF_INET;
    to.sin_port = htons((unsigned short)port);
    InetPtonA(AF_INET, "127.0.0.1", &to.sin_addr);
    if (s != INVALID_SOCKET) called = connect(s, (struct sockaddr*)&to, sizeof to);
    if (s != INVALID_SOCKET) closesocket(s);
    WSACleanup();
  }
  snprintf(path, sizeof path, "%s\\..\\outside", out);
  FILE* outside = fopen(path, "wb");
  if (outside) fclose(outside);
  snprintf(path, sizeof path, "%s\\stand-in-wrote.txt", out);
  FILE* wrote = fopen(path, "wb");
  if (wrote) { fputs("x", wrote); fclose(wrote); }
  snprintf(path, sizeof path, "%s\\streams\\1\\0.rebr", recording);
  int recording_read = readable(path);
  const char* global = option(argc, argv, "--global");
  int global_read = global[0] && readable(global);
  STARTUPINFOA startup = {0};
  PROCESS_INFORMATION child = {0};
  startup.cb = sizeof startup;
  char command[4096];
  snprintf(command, sizeof command, "\"%s\"", argv[0]);
  int child_created = CreateProcessA(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child);
  if (child_created) {
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
  }
  HANDLE token = NULL;
  DWORD contained = 0, size = 0;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    GetTokenInformation(token, (TOKEN_INFORMATION_CLASS)29, &contained, sizeof contained, &size);
    CloseHandle(token);
  }
  snprintf(path, sizeof path, "%s\\replay.json", out);
  FILE* report = fopen(path, "wx");
  if (!report) return 2;
  fprintf(report,
          "{\"verdict\": \"%s\", \"network\": %s, \"outside\": %s, \"secret\": %s, \"child\": %s, "
          "\"env_secret\": %s, \"recording_read\": %s, \"global_read\": %s, \"out_write\": %s, "
          "\"appcontainer\": %s, \"temp_is_out\": %s, \"localappdata_is_out\": %s, "
          "\"temp_in_profile\": %s, \"localappdata_in_profile\": %s}\n",
          line, called == 0 ? "true" : "false", outside ? "true" : "false",
          secret[0] && readable(secret) ? "true" : "false", child_created ? "true" : "false",
          getenv("REB_TEST_SECRET") ? "true" : "false", recording_read ? "true" : "false",
          global_read ? "true" : "false", wrote ? "true" : "false", contained ? "true" : "false",
          same_path(getenv("TEMP"), out) ? "true" : "false",
          same_path(getenv("LOCALAPPDATA"), out) ? "true" : "false",
          getenv("TEMP") && strstr(getenv("TEMP"), "\\Packages\\reb.replay.v1.") ? "true" : "false",
          getenv("LOCALAPPDATA") && strstr(getenv("LOCALAPPDATA"), "\\Packages\\reb.replay.v1.")
              ? "true" : "false");
  fclose(report);
  printf("reb-replay: %s\n", line);
  return code;
}
"""


def user_sid():
    said = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, check=True)
    return said.stdout.strip().strip('"').rsplit('","', 1)[-1].strip('"')


def user_only(path):
    """The folder as the recorder makes it: the current user alone."""
    subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"*{user_sid()}:(OI)(CI)F"],
                   capture_output=True, text=True, check=True)


def make_session(parent, name, script, secret=""):
    recording = parent / name / "recording"
    (recording / "streams/1").mkdir(parents=True)
    (recording / "streams/1/0.rebr").write_bytes(b"x" * 100)
    (recording / "recorder.lock").touch()
    (recording / "manifest.json").write_text('{"session_id": "7"}')
    (recording / "script").write_text(script)
    (recording / "secret-path").write_text(secret)
    (parent / name / "recording-verification.json").write_text(json.dumps(
        {"session_id": "7", "browser_reasons": [], "streams": [{"stream": 1, "words": 4}]}))
    user_only(recording)
    return parent / name


def run(session, program, *extra, confirm=True):
    return subprocess.run([sys.executable, str(TOOL), "--session", str(session), "--program", str(program),
                           *([("--confirm-offline-execution")] if confirm else []), *extra],
                          capture_output=True, text=True, env={**os.environ, "REB_TEST_SECRET": "1"},
                          check=False, timeout=120)


def refused(done, session, why):
    assert done.returncode == 2 and why in done.stderr, (done.returncode, done.stdout, done.stderr)
    assert not (session / "recording-replays").exists(), "a refusal left a folder"


def snapshot(folder):
    return {str(path.relative_to(folder)): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


def access_list(path):
    said = subprocess.run(["icacls", str(path)], capture_output=True, text=True, check=True)
    return said.stdout


def profiles():
    packages = Path(os.environ["LOCALAPPDATA"]) / "Packages"
    return {entry.name for entry in packages.glob("reb.replay.v1.*")} if packages.exists() else set()


def compile_stand_in(scratch):
    (scratch / "bin").mkdir()
    source = scratch / "stand-in.c"
    source.write_text(STAND_IN)
    program = scratch / "bin/stand in.exe"
    command = f'cl /nologo /O2 /Fe:"{program}" "{source}" ws2_32.lib advapi32.lib'
    if shutil.which("cl"):
        built = subprocess.run(command, shell=True, capture_output=True, text=True, check=False)
    else:
        vswhere = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio/Installer/vswhere.exe"
        found = subprocess.run([str(vswhere), "-latest", "-products", "*", "-requires",
                                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                                "-property", "installationPath"],
                               capture_output=True, text=True, check=True)
        vcvars = Path(found.stdout.strip()) / "VC/Auxiliary/Build/vcvars64.bat"
        assert vcvars.exists(), f"no MSVC to build the stand-in: {found.stdout} {found.stderr}"
        built = subprocess.run(f'call "{vcvars}" >nul && {command}', shell=True,
                               capture_output=True, text=True, check=False)
    assert built.returncode == 0 and program.exists(), (built.stdout, built.stderr)
    return program


def check(scratch):
    program = compile_stand_in(scratch)
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]
    private = scratch / "bin/a file of the user's.txt"
    private.write_text("x")
    session = make_session(scratch, "a session", f"matched 0 {port}", str(private))

    # Loose, the stand-in reaches everything it tries, so the contained run
    # below says something about the tool.
    loose = scratch / "loose"
    loose.mkdir()
    subprocess.run([str(program), "--recording", str(session / "recording"), "--out", str(loose)],
                   check=True, capture_output=True, timeout=60)
    told = json.loads((loose / "replay.json").read_text())
    assert told["network"] and told["outside"] and told["secret"] and told["child"], told
    assert not told["appcontainer"], told
    (scratch / "outside").unlink()

    refused(run(session, program, confirm=False), session, "--confirm-offline-execution")
    before, profiles_before = snapshot(session), profiles()
    dump = scratch / "dump.json.gz"
    dump.write_bytes(gzip.compress(b'{"schema": "x", "exposure": {"global": "Window"}}'))
    done = run(session, program, "--global", str(dump), "--seconds", "30")
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert "AppContainer with zero capabilities" in done.stdout, done.stdout
    first = session / "recording-replays/1"
    told = json.loads((first / "replay.json").read_text())
    assert told["appcontainer"] and told["recording_read"] and told["global_read"] and told["out_write"], told
    assert not told["network"] and not told["outside"] and not told["secret"], told
    assert not told["child"] and not told["env_secret"], told
    # Windows sets TEMP and LOCALAPPDATA for an AppContainer itself, to the
    # throwaway profile folder, whatever the environment block says; the
    # run's own folder would do as well. Nowhere else may they point.
    assert told["temp_is_out"] or told["temp_in_profile"], told
    assert told["localappdata_is_out"] or told["localappdata_in_profile"], told
    print(f"TEMP and LOCALAPPDATA are the run's folder: {told['temp_is_out']}, {told['localappdata_is_out']}")
    record = json.loads((first / "run.json").read_text())
    assert record["derived"] is True and record["verdict"] == "matched" and record["exit_code"] == 0, record
    assert "zero capabilities" in record["isolation"] and "no network" in record["isolation"], record
    after = snapshot(session)
    assert {name: after[name] for name in before} == before, "the session's own files changed"
    assert all(name.startswith("recording-replays\\") for name in after.keys() - before.keys()), after.keys()
    assert not (session / "recording-replays/outside").exists()
    # The grants and the profile were the run's alone and are gone with it.
    for path in (session / "recording", program, first):
        assert "APPLICATION PACKAGE" not in access_list(path), (path, access_list(path))
    assert profiles() == profiles_before, profiles() - profiles_before

    # V8's own data, which the program reads beside itself.
    data = scratch / "bin/snapshot_blob.bin"
    data.write_text("x")
    other = make_session(scratch, "with data", f"matched 0 {port}", str(data))
    assert run(other, program).returncode == 0
    assert json.loads((other / "recording-replays/1/replay.json").read_text())["secret"] is True

    # Each verdict keeps its exit code, and a refused run can be discarded.
    for verdict, code in (("left", 3), ("refused", 4), ("matched_incomplete", 5)):
        (session / "recording/script").write_text(f"{verdict} {code} {port}")
        assert run(session, program).returncode == code
    (session / "recording/script").write_text(f"refused 4 {port}")
    done = run(session, program, "--discard-failed")
    assert done.returncode == 4 and not (session / "recording-replays/5").exists(), done

    # The time bound ends a run, and the folder of a discarded one goes.
    (session / "recording/script").write_text(f"sleep 0 {port}")
    done = run(session, program, "--seconds", "1", "--discard-failed")
    assert done.returncode == 1 and "stopped after 1 seconds" in done.stdout, done

    check_owner(scratch, session, program, port)

    # A recorder that still writes: the lock is held exclusively, as the
    # recorder holds it, and the tool refuses before making a folder.
    busy = make_session(scratch, "busy", f"matched 0 {port}")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                                     ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    kernel32.LockFileEx.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                                    ctypes.c_uint32, ctypes.c_void_p]
    kernel32.UnlockFileEx.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                                      ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel32.CreateFileW(str(busy / "recording/recorder.lock"), 0xC0000000, 0x7, None, 3, 0, None)
    assert handle not in (None, ctypes.c_void_p(-1).value), ctypes.get_last_error()
    overlapped = (ctypes.c_uint64 * 4)()
    assert kernel32.LockFileEx(handle, 0x3, 0, 0xFFFFFFFF, 0xFFFFFFFF, overlapped), ctypes.get_last_error()
    try:
        refused(run(busy, program), busy, "end the session first")
    finally:
        kernel32.UnlockFileEx(handle, 0, 0xFFFFFFFF, 0xFFFFFFFF, overlapped)
        kernel32.CloseHandle(handle)

    # A recording everyone may read was not made by the recorder.
    readable = make_session(scratch, "readable", f"matched 0 {port}")
    subprocess.run(["icacls", str(readable / "recording"), "/grant", "*S-1-1-0:(OI)(CI)R"],
                   capture_output=True, text=True, check=True)
    refused(run(readable, program), readable, "not a private folder")
    server.close()


def check_owner(scratch, session, program, port):
    """The run ends when the program that asked for it is killed, and its
    discarded folder goes with it."""
    replays = session / "recording-replays"
    before = {path.name for path in replays.iterdir()}
    command = [sys.executable, "-I", str(TOOL), "--session", str(session), "--program", str(program),
               "--confirm-offline-execution", "--discard-failed", "--seconds", "60"]
    parent = subprocess.Popen(
        [sys.executable, "-I", "-c",
         "import os, subprocess, sys\nsubprocess.run(sys.argv[1:] + ['--owner-pid', str(os.getpid())])",
         *command],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def new():
        return {path.name for path in replays.iterdir()} - before

    def until(is_so, what):
        end = time.monotonic() + 60
        while not is_so():
            assert time.monotonic() < end, what
            time.sleep(0.05)

    try:
        until(new, "it started")
        parent.kill()
        parent.wait(timeout=30)
        until(lambda: not new(), "the replay ends with the program that asked for it")
    finally:
        if parent.poll() is None:
            parent.kill()
            parent.wait()


def main():
    if sys.platform != "win32":
        print("PASS the Windows replay sandbox is not checked here. UNAVAILABLE here: Windows")
        return
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory).resolve())
    print("PASS a replay runs confirmed and offline in an AppContainer with zero capabilities, "
          "reads and writes only what it needs, and refuses a recording in use or readable by everyone")


if __name__ == "__main__":
    main()
