# Gate 2 acceptance on the Azure build VM: build the standalone services
# and the Rust backend from the repo already on the VM (C:\reb), serve the
# owned first-recording fixtures on 127.0.0.1, and start one capture
# session through the Windows launcher with the Brave component build.
#
# Run interactively in RDP PowerShell (not as SYSTEM): Brave needs a
# desktop. Browse the fixture pages, then close Brave or press Ctrl+C in
# this console; the launcher stops everything in order and this script
# prints where the evidence landed.
#
#   powershell -ExecutionPolicy Bypass -File C:\reb-build\vm_acceptance.ps1
#
# CI publishes no artifacts for the services/backend, so they are built
# here from the same branch the Brave build came from. Re-running is
# cheap: cmake/cargo are incremental and a new session directory is made.

param(
    [string]$Repo = "C:\reb",
    [string]$Brave = "C:\reb\browser\worktree\src\out\Component\brave.exe",
    [string]$SessionRoot = "C:\reb-sessions",
    [int]$FixturePort = 8765,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

function Step($Text) { Write-Host "`n=== $Text ===" -ForegroundColor Cyan }
function Fail($Text) { Write-Host "FAILED: $Text" -ForegroundColor Red; exit 1 }

if (-not (Test-Path $Brave)) { Fail "brave.exe not found: $Brave" }
if (-not (Test-Path (Join-Path $Repo "scripts\windows\run_live_session.py"))) {
    Fail "launcher not found under $Repo - is the repo clone there?"
}

$Python = "C:\Python312\python.exe"
if (-not (Test-Path $Python)) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $cmd) { Fail "python not found (expected C:\Python312\python.exe)" }
    $Python = $cmd.Source
}

if (-not $SkipBuild) {
    Step "Update repo to windows-port-jaga head (worktree/out untouched)"
    # The bootstrap cloned $Repo as SYSTEM (scheduled task), so git run
    # interactively as azureuser refuses it: "detected dubious ownership".
    # Trust exactly this repo (idempotent), never '*'.
    $safeDir = $Repo.Replace("\", "/")
    $knownSafe = @(git config --global --get-all safe.directory 2>$null)
    if ($knownSafe -notcontains $safeDir) {
        git config --global --add safe.directory $safeDir
        if ($LASTEXITCODE -ne 0) { Fail "git config safe.directory failed" }
    }
    git -C $Repo fetch origin windows-port-jaga
    if ($LASTEXITCODE -ne 0) { Fail "git fetch failed" }
    git -C $Repo reset --hard origin/windows-port-jaga
    if ($LASTEXITCODE -ne 0) { Fail "git reset failed" }
    git -C $Repo log --oneline -1

    Step "Build standalone services (CMake + MSVC, Release)"
    $cmake = (Get-Command cmake -ErrorAction SilentlyContinue).Source
    if (-not $cmake) {
        $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
        $vs = & $vswhere -latest -property installationPath
        $candidate = Join-Path $vs "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
        if (Test-Path $candidate) { $cmake = $candidate }
    }
    if (-not $cmake) { Fail "cmake not found in PATH or Visual Studio" }
    & $cmake -S $Repo -B (Join-Path $Repo "build-windows") -A x64
    if ($LASTEXITCODE -ne 0) { Fail "cmake configure failed" }
    & $cmake --build (Join-Path $Repo "build-windows") --config Release --parallel
    if ($LASTEXITCODE -ne 0) { Fail "services build failed" }

    Step "Build Rust backend + VM analyzer (cargo, release)"
    $cargo = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
    if (-not (Test-Path $cargo)) {
        Write-Host "cargo missing - installing rustup (stable, MSVC)..."
        $rustup = Join-Path $env:TEMP "rustup-init.exe"
        Invoke-WebRequest -UseBasicParsing "https://win.rustup.rs/x86_64" -OutFile $rustup
        & $rustup -y --default-toolchain stable --profile minimal
        if ($LASTEXITCODE -ne 0) { Fail "rustup install failed" }
    }
    if (-not (Test-Path $cargo)) { Fail "cargo still missing after rustup" }
    & $cargo build --release --locked `
        --manifest-path (Join-Path $Repo "apps\origin-trace-backend\Cargo.toml") `
        --bin origin-trace-backend --bin origin-trace-vm
    if ($LASTEXITCODE -ne 0) { Fail "cargo build failed" }
}

$services = Join-Path $Repo "build-windows\Release"
$backend = Join-Path $Repo "apps\origin-trace-backend\target\release\origin-trace-backend.exe"
foreach ($exe in @("reb-event-broker.exe", "reb-artifact-receiver.exe",
                   "reb-recorder.exe", "reb-console.exe", "reb-decoder.exe")) {
    if (-not (Test-Path (Join-Path $services $exe))) { Fail "missing $services\$exe" }
}
if (-not (Test-Path $backend)) { Fail "missing $backend" }
if (-not (Test-Path (Join-Path (Split-Path $backend) "origin-trace-vm.exe"))) {
    Fail "missing origin-trace-vm.exe beside the backend"
}

Step "Serve fixtures on 127.0.0.1:$FixturePort"
$fixtures = Join-Path $Repo "tools\fixtures\first-recording"
$server = Start-Process -FilePath $Python -PassThru -WindowStyle Hidden `
    -ArgumentList @("-m", "http.server", "$FixturePort", "--bind", "127.0.0.1",
                    "--directory", $fixtures)
Start-Sleep 2
if ($server.HasExited) { Fail "fixture server exited (port $FixturePort busy?)" }

try {
    Step "Capture session (gate 2) - browse, then close Brave or Ctrl+C here"
    Write-Host "Start page: http://127.0.0.1:$FixturePort/plain.html"
    Write-Host "Also try:   js-vm.html  wasm-vm.html  dom.html  fetch.html  worker.html  iframe.html"
    & $Python (Join-Path $Repo "scripts\windows\run_live_session.py") `
        --session-root $SessionRoot `
        --build-dir $services `
        --backend $backend `
        --brave-binary $Brave `
        --category-mask 4095 `
        --native-console `
        --start-url "http://127.0.0.1:$FixturePort/plain.html"
    $launcherExit = $LASTEXITCODE
} finally {
    if (-not $server.HasExited) { Stop-Process -Id $server.Id -Force }
}

Step "Evidence check"
$session = Get-ChildItem $SessionRoot -Directory |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $session) { Fail "no session directory under $SessionRoot" }
Write-Host "Session: $($session.FullName)"
Get-ChildItem $session.FullName | Sort-Object Name |
    Format-Table Name, Length, LastWriteTime -AutoSize
$events = Join-Path $session.FullName "events.jsonl"
if (Test-Path $events) {
    $lines = (Get-Content $events | Measure-Object -Line).Lines
    Write-Host "events.jsonl: $lines lines"
} else {
    Write-Host "events.jsonl: MISSING" -ForegroundColor Red
}
$artifacts = Join-Path $session.FullName "artifacts"
if (Test-Path $artifacts) {
    $count = (Get-ChildItem $artifacts -Recurse -File | Measure-Object).Count
    Write-Host "artifacts: $count files"
}
Write-Host "launcher exit code: $launcherExit"
Write-Host "Paste this whole Evidence check block back for the gate 2 verdict."
