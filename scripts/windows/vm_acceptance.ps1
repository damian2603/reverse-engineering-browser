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
# -SkipBuild skips only the builds; the repo update above always runs so
# launcher fixes reach the VM on a rerun.

param(
    [string]$Repo = "C:\reb",
    [string]$Brave = "C:\reb\browser\worktree\src\out\Component\brave.exe",
    [string]$SessionRoot = "C:\reb-sessions",
    [int]$FixturePort = 8765,
    [switch]$SkipBuild,
    [ValidateSet("off","light","complete")][string]$RecordingMode = "off"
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

if (-not $SkipBuild) {
    Step "Build standalone services (CMake + MSVC, Release)"
    # Robust cmake discovery: vswhere -latest can return nothing for a
    # BuildTools-only install in an interactive session (observed on the
    # Azure VM), and Join-Path on that $null killed the script. Try PATH,
    # vswhere (all products), well-known VS/CMake locations, then download
    # a pinned portable cmake as a last resort. Never Join-Path a $null.
    $cmake = $null
    $cmd = Get-Command cmake -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and (Test-Path $cmd.Source)) { $cmake = $cmd.Source }
    if (-not $cmake) {
        $rel = "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
        $roots = @()
        $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
        if (Test-Path $vswhere) {
            foreach ($args in @(@("-latest", "-products", "*", "-property", "installationPath"),
                                @("-all", "-products", "*", "-property", "installationPath"),
                                @("-latest", "-property", "installationPath"))) {
                $found = @(& $vswhere @args 2>$null) | Where-Object { $_ -and $_.Trim() }
                foreach ($line in $found) { $roots += $line.Trim() }
                if ($roots.Count -gt 0) { break }
            }
        }
        foreach ($base in @("${env:ProgramFiles(x86)}\Microsoft Visual Studio",
                            "$env:ProgramFiles\Microsoft Visual Studio")) {
            if ($base -and (Test-Path $base)) {
                $roots += @(Get-ChildItem $base -Directory -ErrorAction SilentlyContinue |
                    ForEach-Object { Get-ChildItem $_.FullName -Directory -ErrorAction SilentlyContinue } |
                    ForEach-Object { $_.FullName })
            }
        }
        foreach ($root in ($roots | Select-Object -Unique)) {
            if (-not $root) { continue }
            $candidate = Join-Path $root $rel
            if (Test-Path $candidate) { $cmake = $candidate; break }
        }
        if (-not $cmake) {
            foreach ($candidate in @("$env:ProgramFiles\CMake\bin\cmake.exe",
                                     "${env:ProgramFiles(x86)}\CMake\bin\cmake.exe",
                                     "C:\reb-build\cmake\bin\cmake.exe")) {
                if ($candidate -and (Test-Path $candidate)) { $cmake = $candidate; break }
            }
        }
    }
    if (-not $cmake) {
        Write-Host "cmake not found locally - downloading portable cmake 3.31.6..."
        $zip = "C:\reb-build\cmake-3.31.6-windows-x86_64.zip"
        Invoke-WebRequest -UseBasicParsing `
            "https://github.com/Kitware/CMake/releases/download/v3.31.6/cmake-3.31.6-windows-x86_64.zip" `
            -OutFile $zip
        Expand-Archive -Path $zip -DestinationPath "C:\reb-build\cmake-extract" -Force
        $found = Get-ChildItem "C:\reb-build\cmake-extract" -Recurse -Filter cmake.exe |
            Select-Object -First 1
        if ($found) { $cmake = $found.FullName }
    }
    if (-not $cmake) { Fail "cmake not found in PATH, Visual Studio, or download" }
    Write-Host "cmake: $cmake"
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

# Unique session root per run: a rerun must never collide with (or be
# mistaken for) an earlier session under the shared root.
$RunRoot = Join-Path $SessionRoot ("run-" + (Get-Date -Format "yyyyMMdd-HHmmss") + "-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $RunRoot -Force | Out-Null
Write-Host "Session root for this run: $RunRoot"

try {
    Step "Capture session (gate 2/3, recording=$RecordingMode) - browse, then close Brave or Ctrl+C here"
    Write-Host "Start page: http://127.0.0.1:$FixturePort/plain.html"
    Write-Host "Also try:   js-vm.html  wasm-vm.html  dom.html  fetch.html  worker.html  iframe.html"
    & $Python (Join-Path $Repo "scripts\windows\run_live_session.py") `
        --session-root $RunRoot `
        --build-dir $services `
        --backend $backend `
        --brave-binary $Brave `
        --category-mask 4095 `
        --native-console `
        --recording-mode $RecordingMode `
        --start-url "http://127.0.0.1:$FixturePort/plain.html"
    $launcherExit = $LASTEXITCODE
} finally {
    if (-not $server.HasExited) { Stop-Process -Id $server.Id -Force }
}

Step "Evidence check"
$session = Get-ChildItem $RunRoot -Directory |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $session) { Fail "no session directory under $RunRoot" }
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
$verdict = Join-Path $session.FullName "recording-verification.txt"
if (Test-Path $verdict) { Write-Host "recording verdict:"; Get-Content $verdict }
elseif ($RecordingMode -ne "off") { Write-Host "recording verdict: MISSING" -ForegroundColor Red }
Write-Host "Paste this whole Evidence check block back for the gate verdict."
