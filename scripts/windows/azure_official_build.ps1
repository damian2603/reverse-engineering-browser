<#
.SYNOPSIS
  Official-style (non-component) Brave Windows build on the Azure VM.

.DESCRIPTION
  Reuses everything the component build already paid for on reb-brave:
  the synced Chromium/Brave/V8 tree, REB patches, tools, VS/SDK, the
  standalone services + Rust backend in C:\reb\build-windows, and -
  by copying out\Component to out\Release before gn gen - every ninja
  object whose command line does not change. Honest limit: flipping
  is_component_build changes the COMPONENT_BUILD define and DLL export
  macros, so a large share of C++ TUs recompiles anyway; generated
  files, mojom, resources and unchanged TUs are reused. This is NOT
  "only a relink", and NOT a true is_official_build=true build: that
  re-enables ThinLTO + PGO, which a 4 vCPU / 16 GiB VM cannot link in
  reasonable time. Release here = is_component_build=false,
  is_debug=false, dcheck_always_on=false, symbol_level=0, no ThinLTO:
  one chrome.dll, a runtime payload of a few hundred MB instead of
  the component build's thousands of DLLs.

  Resumable like azure_bootstrap.ps1: phases prepare/build/package in
  C:\reb-build\official-state.json, heartbeat STATUS in
  C:\reb-build\OFFICIAL-STATUS.txt, logs official-*.log beside it.
  Run detached as a scheduled task (SYSTEM), same pattern as
  RebBraveBuild; rerun the one-liner after any failure and ninja
  resumes from out\Release. Final artifact:
  C:\reb-build\reb-windows-<Version>.zip (+ .sha256.txt), packaged
  with package_zip.py from the runtime allowlist only (obj/gen never
  ship) and verified with --verify before DONE is reported.

  COST: VM bills ~$0.45/h while running. When OFFICIAL-STATUS.txt
  says DONE or FAILED, download the ZIP, then Stop (deallocate) or
  Delete the VM in the portal.

  FRESH VM (-Fresh): no component tree needed. Phases become
  bootstrap/services/prepare/build/package: azure_bootstrap.ps1 runs
  tools..sync only (-ToPhase sync, no Component build), services +
  Rust backend are built here (cmake/cargo, like vm_acceptance.ps1),
  then Release builds directly. Download BOTH scripts by commit SHA
  to C:\reb-build first (raw branch URLs are cached by GitHub).
#>
[CmdletBinding()]
param(
  [string]$Branch = 'windows-port-jaga',
  [string]$Root = 'C:\reb',
  [string]$WorkDir = 'C:\reb-build',
  [string]$Version = '0.1.1',
  [ValidateSet('', 'bootstrap', 'services', 'prepare', 'build', 'package')]
  [string]$FromPhase = '',
  # Copy out\Component objects into out\Release first (default).
  # Incremental and resumable; see Invoke-ObjectReuseCopy.
  [switch]$NoReuseObjects,
  # Fresh VM: bootstrap tools..sync + services/backend first (above).
  [switch]$Fresh,
  [string]$BootstrapScript = 'C:\reb-build\azure_bootstrap.ps1'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$script:Phases = if ($Fresh) {
  @('bootstrap', 'services', 'prepare', 'build', 'package')
} else {
  @('prepare', 'build', 'package')
}
$script:StateFile = Join-Path $WorkDir 'official-state.json'
$script:StatusFile = Join-Path $WorkDir 'OFFICIAL-STATUS.txt'
$script:LogFile = Join-Path $WorkDir 'official-build-main.log'
$script:CurrentPhase = 'start'
$script:StartedAt = Get-Date
$script:SrcDir = Join-Path $Root 'browser\worktree\src'
$script:BraveDir = Join-Path $script:SrcDir 'brave'
$script:OutDir = Join-Path $script:SrcDir 'out\Release'
$script:ComponentDir = Join-Path $script:SrcDir 'out\Component'
$script:Python = 'C:\Python312\python.exe'

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

function Write-Log([string]$Message) {
  $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
  Write-Host $line
  for ($i = 0; $i -lt 10; $i++) {
    try {
      $fs = [IO.File]::Open($script:LogFile, [IO.FileMode]::Append,
        [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
      try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($line + "`r`n")
        $fs.Write($bytes, 0, $bytes.Length)
      } finally { $fs.Dispose() }
      return
    } catch { Start-Sleep -Milliseconds 200 }
  }
}

function Get-FreeGiB { [math]::Round((Get-PSDrive C).Free / 1GB, 1) }

function Write-Status([string]$State, [string]$Detail = '') {
  $elapsed = [math]::Round(((Get-Date) - $script:StartedAt).TotalMinutes)
  $lines = @(
    "state: $State",
    "phase: $script:CurrentPhase",
    "detail: $Detail",
    "updated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')",
    "elapsed_min_this_run: $elapsed",
    "free_gib_c: $(Get-FreeGiB)",
    "log: $script:LogFile",
    "artifact: $(Join-Path $WorkDir "reb-windows-$Version.zip")"
  )
  for ($i = 0; $i -lt 10; $i++) {
    try { Set-Content -Path $script:StatusFile -Value $lines; break }
    catch { Start-Sleep -Milliseconds 200 }
  }
}

function Get-State {
  if (Test-Path $script:StateFile) {
    try { return (Get-Content $script:StateFile -Raw | ConvertFrom-Json) } catch { }
  }
  return [pscustomobject]@{ done = @() }
}

function Test-PhaseDone([string]$Phase) {
  return @((Get-State).done) -contains $Phase
}

function Set-PhaseDone([string]$Phase) {
  $state = Get-State
  $done = @(@($state.done) + $Phase | Select-Object -Unique)
  [pscustomobject]@{ done = $done; updated = (Get-Date).ToString('o') } |
    ConvertTo-Json | Set-Content $script:StateFile
  Write-Log "phase done: $Phase"
}

# Same cmd.exe /s /c quoting and heartbeat as azure_bootstrap.ps1
# Invoke-LoggedCommand (corepack/pnpm are .cmd shims; see there).
function Invoke-LoggedCommand {
  param(
    [string]$Name,
    [string]$CommandLine,
    [string]$WorkingDirectory,
    [string]$LogBase
  )
  $outLog = Join-Path $WorkDir "$LogBase.log"
  $errLog = Join-Path $WorkDir "$LogBase.err.log"
  Write-Log "$Name : cmd /c $CommandLine (cwd $WorkingDirectory)"
  $proc = Start-Process -FilePath $env:ComSpec `
    -ArgumentList ('/s /c "' + $CommandLine + '"') `
    -WorkingDirectory $WorkingDirectory `
    -NoNewWindow -PassThru `
    -RedirectStandardOutput $outLog -RedirectStandardError $errLog
  $null = $proc.Handle
  $shown = 0
  while (-not $proc.HasExited) {
    Start-Sleep -Seconds 60
    $lines = @(Get-Content $outLog -Tail 3 -ErrorAction SilentlyContinue)
    $last = ''
    if ($lines.Count -gt 0) { $last = $lines[$lines.Count - 1] }
    if ($last.Length -gt 300) { $last = $last.Substring(0, 300) }
    $size = 0
    try { $size = (Get-Item $outLog -ErrorAction Stop).Length } catch { }
    if ($size -gt $shown) {
      $lines | ForEach-Object {
        $line = $_; if ($line.Length -gt 300) { $line = $line.Substring(0, 300) }
        Write-Log "  $line"
      }
      $shown = $size
    }
    Write-Status 'RUNNING' "$Name | $last"
    Write-Log "[heartbeat] $Name running, $(Get-FreeGiB) GiB free | $last"
    if ((Get-FreeGiB) -lt 5) { Write-Log 'WARNING: disk nearly full' }
  }
  $proc.WaitForExit()
  $proc.Refresh()
  $code = $proc.ExitCode
  if ($null -eq $code) { $code = -1 }
  Write-Log "$Name exit code: $code"
  if ($code -ne 0) {
    foreach ($f in @($outLog, $errLog)) {
      Write-Log "--- $f (last 80 lines) ---"
      Get-Content $f -Tail 80 -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Log $_ }
    }
    throw "$Name failed with exit code $code; see $outLog / $errLog"
  }
}

function Set-BuildEnv {
  # Long-build protections + env proven by the component build.
  try { powercfg /change standby-timeout-ac 0 2>$null } catch { }
  try { powercfg /change hibernate-timeout-ac 0 2>$null } catch { }
  foreach ($dir in @($Root, $WorkDir)) {
    try { Add-MpPreference -ExclusionPath $dir -ErrorAction Stop } catch { }
  }
  $pem = Join-Path $WorkDir 'cacert.pem'
  if (Test-Path $pem) {
    $env:SSL_CERT_FILE = $pem
    $env:REQUESTS_CA_BUNDLE = $pem
  }
  $env:DEPOT_TOOLS_WIN_TOOLCHAIN = '0'
  $env:DEPOT_TOOLS_UPDATE = '0'
  # The monolithic chrome.dll link is the RAM peak. 16 GiB: local=2
  # so the link is not competing for RAM. 32 GiB (D8s_v6 fresh VM):
  # local=4, still leaving headroom for the link.
  $ramGiB = 0
  try {
    $ramGiB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
  } catch { }
  $env:SISO_LIMITS = if ($ramGiB -ge 28) { 'local=4' } else { 'local=2' }
  Write-Log "RAM ${ramGiB} GiB -> SISO_LIMITS=$env:SISO_LIMITS"
  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  if (Test-Path $vswhere) {
    $vs = & $vswhere -latest -products * `
      -requires Microsoft.VisualStudio.Component.VC.ATLMFC `
      -property installationPath | Select-Object -First 1
    if ($vs) {
      $env:vs2022_install = $vs
      $env:vs2026_install = $vs
    }
  }
  if (-not $env:vs2022_install) {
    throw 'VS with ATL/MFC not found (vswhere); run azure_bootstrap tools phase first'
  }
  Write-Log "env: SISO_LIMITS=$env:SISO_LIMITS vs=$env:vs2022_install free=$(Get-FreeGiB) GiB"
}

function Sync-RepoAndOverlay {
  # Latest launcher/overlay/package fixes must reach the tree, exactly
  # like Invoke-Build in azure_bootstrap.ps1: fetch+reset the repo,
  # textual dllexport fixups, overlay copy, NO brave_sync resync (the
  # patch stack may have grown past this tree; sync refuses that).
  git -C $Root config --global --add safe.directory ($Root.Replace('\', '/')) 2>$null
  git -C $Root fetch --quiet --depth 1 origin $Branch
  if ($LASTEXITCODE -ne 0) { throw 'repo fetch failed' }
  git -C $Root reset --hard --quiet FETCH_HEAD
  Write-Log "repo head: $(git -C $Root rev-parse --short HEAD)"
  $fixups = @(
    @('browser\worktree\src\v8\src\execution\isolate.h',
      'V8_EXPORT_PRIVATE void NoteRebMemoryLimit', 'void NoteRebMemoryLimit'),
    @('browser\worktree\src\v8\src\execution\isolate.h',
      'V8_EXPORT_PRIVATE int64_t ObserveRebTemporalClock', 'int64_t ObserveRebTemporalClock'),
    @('browser\worktree\src\v8\src\execution\reb-host-inputs.h',
      'V8_EXPORT_PRIVATE static void NoteStackOverflow', 'static void NoteStackOverflow')
  )
  foreach ($f in $fixups) {
    $path = Join-Path $Root $f[0]
    if (Test-Path $path) {
      $text = [IO.File]::ReadAllText($path)
      if ($text.Contains($f[1])) {
        [IO.File]::WriteAllText($path, $text.Replace($f[1], $f[2]))
        Write-Log "dllexport fixup applied: $($f[0])"
      }
    }
  }
  $overlaySrc = Join-Path $Root 'browser\integration\brave\overlay\components\reverse_engineering_browser'
  $overlayDst = Join-Path $script:SrcDir 'brave\components\reverse_engineering_browser'
  if ((Test-Path $overlaySrc) -and (Test-Path $overlayDst)) {
    Copy-Item -Path (Join-Path $overlaySrc '*') -Destination $overlayDst -Recurse -Force
    Write-Log 'overlay copy applied to worktree'
  }
}

$script:GnOverrides = @(
  'symbol_level = 0',
  'blink_symbol_level = 0',
  'v8_symbol_level = 0',
  # metagen harvest-driver clang exits 1 deterministically on this VM.
  'v8_use_metagen = false',
  # Official-style without ThinLTO/PGO (see header): monolithic link,
  # DCHECKs compiled out like a shipped build.
  'is_official_build = false',
  'is_component_build = false',
  'dcheck_always_on = false',
  'use_thin_lto = false'
)

function Invoke-ObjectReuseCopy {
  # Seed out\Release from out\Component. Robocopy exit codes are a
  # bitmask, not a plain failure: 0-7 = success (1 copied, 2 extra,
  # 4 mismatched), 8 = some files failed to copy, 16 = fatal. Exit 9
  # (copied + copy errors) killed prepare on 2026-12-28 with the
  # output discarded, so the failing files were never named. Now:
  # the full robocopy log lands in official-robocopy.log, error lines
  # are echoed to the main log, one retry pass runs (transient locks
  # from Defender or a still-running component Brave usually clear),
  # and a second failure does NOT fail prepare - reuse is only an
  # optimization, so partial destination files named in the log are
  # deleted (ninja must never trust a truncated object) and the
  # build continues; ninja rebuilds whatever is missing.
  $log = Join-Path $WorkDir 'official-robocopy.log'
  New-Item -ItemType Directory -Force -Path $script:OutDir | Out-Null
  $braveProcs = @(Get-Process brave -ErrorAction SilentlyContinue)
  if ($braveProcs.Count -gt 0) {
    Write-Log "note: $($braveProcs.Count) brave process(es) running; exe/dll are excluded from the copy, so they cannot block it"
  }
  # exe/dll/pdb/ilk/exp: component binaries are deleted after the
  # copy anyway and are the files a running Brave or Defender locks.
  # args/build.ninja: regenerated for Release by prepare_only, and
  # excluding build.ninja keeps a rerun after a failed copy resuming
  # the copy instead of mistaking the copied file for a generated one.
  $robocopyArgs = @(
    '/E', '/XJ', '/NFL', '/NDL', '/NJH', '/NP',
    '/R:2', '/W:2', '/MT:8',
    '/XD', 'siso_output',
    '/XF', '*.exe', '*.dll', '*.pdb', '*.ilk', '*.exp',
           'args.gn', 'args_generated.gni',
           'build.ninja', 'build.ninja.d', 'toolchain.ninja',
    "/LOG:$log"
  )
  for ($pass = 1; $pass -le 2; $pass++) {
    Write-Log "copying out\Component -> out\Release for object reuse (robocopy pass $pass, log $log)"
    Write-Status 'RUNNING' "robocopy object reuse pass $pass"
    robocopy $script:ComponentDir $script:OutDir @robocopyArgs | Out-Null
    $code = $LASTEXITCODE
    Write-Log "robocopy pass $pass exit code: $code (0-7 ok, 8+ copy errors)"
    if ($code -lt 8) { return }
    $errorLines = @(Select-String -Path $log -Pattern 'ERROR \d+' `
      -ErrorAction SilentlyContinue | ForEach-Object { $_.Line.Trim() })
    $errorLines | Select-Object -First 30 |
      ForEach-Object { Write-Log "  robocopy: $_" }
    if ($pass -eq 1) {
      Write-Log 'retrying the copy once; already-copied files are skipped'
      Start-Sleep -Seconds 10
      continue
    }
    # Second failure: delete the destination counterpart of every
    # source file robocopy named, so no partial copy survives, then
    # continue degraded instead of failing the whole build.
    $removed = 0
    $unmapped = 0
    $named = @()
    foreach ($line in $errorLines) {
      if ($line -match '(?:Copying File|Copying Directory|Accessing Source Directory|Accessing Destination Directory)\s+(.+?)\s*$') {
        $named += $Matches[1]
      } else {
        $unmapped++
      }
    }
    foreach ($src in @($named | Select-Object -Unique)) {
      if ($src.StartsWith($script:ComponentDir,
            [StringComparison]::OrdinalIgnoreCase)) {
        $dst = $script:OutDir + $src.Substring($script:ComponentDir.Length)
        if (Test-Path $dst -PathType Leaf) {
          Remove-Item $dst -Force -ErrorAction SilentlyContinue
          $removed++
        }
      } else {
        $unmapped++
      }
    }
    Write-Log "WARNING: robocopy still exit $code after retry; removed $removed partial destination file(s), $unmapped error line(s) not mapped to a file; continuing without full reuse - ninja rebuilds anything missing (full log: $log)"
  }
}

function Invoke-Bootstrap {
  # Fresh VM: tools/clone/init/sync from the proven component
  # bootstrap, stopping before its Component prepare/build/package.
  if (-not (Test-Path $BootstrapScript)) {
    $url = "https://raw.githubusercontent.com/damian2603/" +
      "reverse-engineering-browser/$Branch/scripts/windows/azure_bootstrap.ps1"
    Write-Log "bootstrap script missing; downloading branch copy: $url"
    Invoke-WebRequest -UseBasicParsing $url -OutFile $BootstrapScript
  }
  Invoke-LoggedCommand -Name 'azure_bootstrap -ToPhase sync' `
    -CommandLine "powershell.exe -ExecutionPolicy Bypass -File `"$BootstrapScript`" -Branch $Branch -Root `"$Root`" -WorkDir `"$WorkDir`" -ToPhase sync" `
    -WorkingDirectory $WorkDir -LogBase 'official-bootstrap'
}

function Invoke-Services {
  # Standalone services + Rust backend, same builds vm_acceptance.ps1
  # proved on the component VM; package_zip.py requires both.
  Set-BuildEnv
  $cmake = $null
  $cmd = Get-Command cmake -ErrorAction SilentlyContinue
  if ($cmd -and $cmd.Source -and (Test-Path $cmd.Source)) { $cmake = $cmd.Source }
  if (-not $cmake -and $env:vs2022_install) {
    $candidate = Join-Path $env:vs2022_install `
      'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
    if (Test-Path $candidate) { $cmake = $candidate }
  }
  if (-not $cmake) {
    Write-Log 'cmake not found locally - downloading portable cmake 3.31.6'
    $zip = Join-Path $WorkDir 'cmake-3.31.6-windows-x86_64.zip'
    Invoke-WebRequest -UseBasicParsing `
      'https://github.com/Kitware/CMake/releases/download/v3.31.6/cmake-3.31.6-windows-x86_64.zip' `
      -OutFile $zip
    Expand-Archive -Path $zip -DestinationPath (Join-Path $WorkDir 'cmake-extract') -Force
    $found = Get-ChildItem (Join-Path $WorkDir 'cmake-extract') -Recurse `
      -Filter cmake.exe | Select-Object -First 1
    if ($found) { $cmake = $found.FullName }
  }
  if (-not $cmake) { throw 'cmake not found in PATH, Visual Studio, or download' }
  Write-Log "cmake: $cmake"
  Invoke-LoggedCommand -Name 'cmake configure services' `
    -CommandLine "`"$cmake`" -S `"$Root`" -B `"$Root\build-windows`" -A x64" `
    -WorkingDirectory $Root -LogBase 'official-cmake-configure'
  Invoke-LoggedCommand -Name 'cmake build services Release' `
    -CommandLine "`"$cmake`" --build `"$Root\build-windows`" --config Release --parallel" `
    -WorkingDirectory $Root -LogBase 'official-cmake-build'
  # SYSTEM profile is a poor rustup home; keep the toolchain in WorkDir.
  $env:RUSTUP_HOME = Join-Path $WorkDir 'rustup'
  $env:CARGO_HOME = Join-Path $WorkDir 'cargo'
  $cargo = Join-Path $env:CARGO_HOME 'bin\cargo.exe'
  if (-not (Test-Path $cargo)) {
    $userCargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
    if (Test-Path $userCargo) { $cargo = $userCargo }
  }
  if (-not (Test-Path $cargo)) {
    Write-Log 'cargo missing - installing rustup (stable, MSVC)'
    $rustup = Join-Path $WorkDir 'rustup-init.exe'
    Invoke-WebRequest -UseBasicParsing 'https://win.rustup.rs/x86_64' -OutFile $rustup
    Invoke-LoggedCommand -Name 'rustup install' `
      -CommandLine "`"$rustup`" -y --default-toolchain stable --profile minimal" `
      -WorkingDirectory $WorkDir -LogBase 'official-rustup'
  }
  if (-not (Test-Path $cargo)) { throw "cargo still missing: $cargo" }
  Invoke-LoggedCommand -Name 'cargo build backend + vm analyzer' `
    -CommandLine "`"$cargo`" build --release --locked --manifest-path `"$Root\apps\origin-trace-backend\Cargo.toml`" --bin origin-trace-backend --bin origin-trace-vm" `
    -WorkingDirectory $Root -LogBase 'official-cargo'
}

function Invoke-Prepare {
  Set-BuildEnv
  Sync-RepoAndOverlay
  if (-not $Fresh -and
      -not (Test-Path (Join-Path $script:ComponentDir 'brave.exe'))) {
    throw 'out\Component\brave.exe missing; this script reuses the component tree - run azure_bootstrap first, or use -Fresh on a new VM'
  }
  if ((Get-FreeGiB) -lt 60) {
    throw "only $(Get-FreeGiB) GiB free; Release out needs ~60 GiB headroom"
  }
  # Reuse objects: seed out\Release from out\Component so ninja keeps
  # every action whose command line is unchanged by the component flip.
  # Runs on every prepare (not only when build.ninja is absent): the
  # copy is incremental, build.ninja/args are excluded from it, and a
  # rerun after a failed copy must resume naming/deleting the files
  # that failed instead of trusting the partial tree. Prepare itself
  # is skipped once marked done, so this never runs beside a build.
  if (-not $NoReuseObjects -and (Test-Path $script:ComponentDir)) {
    Invoke-ObjectReuseCopy
    # Stale component binaries must not survive into the package; the
    # Release link recreates brave.exe/chrome.dll. Objects stay.
    Get-ChildItem $script:OutDir -File |
      Where-Object { $_.Extension -in @('.exe', '.dll') } |
      Remove-Item -Force
    Write-Log 'object reuse copy done; stale exe/dll removed'
  }
  Invoke-LoggedCommand -Name 'brave prepare Release' `
    -CommandLine 'corepack pnpm run build Release --target_os=win --target_arch=x64 --prepare_only' `
    -WorkingDirectory $script:BraveDir -LogBase 'official-prepare'
  New-Item -ItemType Directory -Force -Path $script:OutDir | Out-Null
  $argsGn = Join-Path $script:OutDir 'args.gn'
  $lines = @(
    '# Seeded by azure_official_build.ps1: import must stay, overrides after it.',
    'import("//out/Release/args_generated.gni")'
  ) + $script:GnOverrides
  $lines | Set-Content -Path $argsGn
  Get-Content $argsGn | ForEach-Object { Write-Log "args.gn: $_" }
}

function Invoke-Build {
  Set-BuildEnv
  Sync-RepoAndOverlay
  $argsGn = Join-Path $script:OutDir 'args.gn'
  if (-not (Test-Path $argsGn)) {
    throw "args.gn missing before build: $argsGn (rerun -FromPhase prepare)"
  }
  $argsText = Get-Content $argsGn -Raw
  if ($argsText -match 'is_debug\s*=\s*true') {
    throw 'args.gn sets is_debug=true; refusing a debug build'
  }
  foreach ($line in $script:GnOverrides) {
    if (-not $argsText.Contains($line)) {
      Add-Content -Path $argsGn -Value $line
      Write-Log "appended missing override to args.gn: $line"
    }
  }
  if ((Get-FreeGiB) -lt 30) {
    throw "only $(Get-FreeGiB) GiB free before build"
  }
  $gn = ($script:GnOverrides | ForEach-Object {
    $kv = $_ -split '\s*=\s*'
    "--gn $($kv[0]):$($kv[1])"
  }) -join ' '
  $buildCmd = "corepack pnpm run build Release --target_os=win --target_arch=x64 $gn"
  Invoke-LoggedCommand -Name 'brave build Release (official-style)' `
    -CommandLine $buildCmd `
    -WorkingDirectory $script:BraveDir -LogBase 'official-build'
  foreach ($required in @('brave.exe', 'chrome.dll', 'resources.pak')) {
    if (-not (Test-Path (Join-Path $script:OutDir $required))) {
      throw "build finished but $required missing in out\Release"
    }
  }
  $dlls = @(Get-ChildItem $script:OutDir -Filter '*.dll' -File)
  Write-Log "built out\Release\brave.exe; top-level DLLs: $($dlls.Count) (component build had thousands)"
}

function Invoke-Package {
  Set-BuildEnv
  $services = Join-Path $Root 'build-windows\Release'
  $backend = Join-Path $Root 'apps\origin-trace-backend\target\release\origin-trace-backend.exe'
  foreach ($required in @(
      (Join-Path $services 'reb-event-broker.exe'),
      (Join-Path $services 'reb-recording-verify.exe'), $backend)) {
    if (-not (Test-Path $required)) {
      throw "package input missing: $required (run vm_acceptance build first)"
    }
  }
  $zip = Join-Path $WorkDir "reb-windows-$Version.zip"
  $cmd = "`"$script:Python`" `"$Root\scripts\windows\package_zip.py`" " +
    "--brave-dir `"$script:OutDir`" --services-dir `"$services`" " +
    "--backend `"$backend`" --version $Version --output `"$zip`""
  Invoke-LoggedCommand -Name 'package_zip' -CommandLine $cmd `
    -WorkingDirectory $Root -LogBase 'official-package'
  $verify = "`"$script:Python`" `"$Root\scripts\windows\package_zip.py`" --verify `"$zip`""
  Invoke-LoggedCommand -Name 'package_zip --verify' -CommandLine $verify `
    -WorkingDirectory $Root -LogBase 'official-verify'
  $item = Get-Item $zip
  $hash = (Get-FileHash $zip -Algorithm SHA256).Hash
  Set-Content -Path "$zip.sha256.txt" -Value "$hash  $($item.Name)"
  Write-Log ("packaged {0}: {1} MiB, SHA256 {2}" -f `
    $item.Name, [math]::Round($item.Length / 1MB, 1), $hash)
}

# ----------------------------------------------------------------- main
$script:Mutex = New-Object Threading.Mutex($false, 'Global\RebOfficialBuild')
if (-not $script:Mutex.WaitOne(0)) {
  Write-Host 'another azure_official_build instance is already running; exiting'
  exit 2
}
# Never run beside the component bootstrap: same tree, same out dirs.
$bootstrapMutex = New-Object Threading.Mutex($false, 'Global\RebBraveBuild')
if (-not $bootstrapMutex.WaitOne(0)) {
  Write-Host 'azure_bootstrap (component build) is running; refusing to share the tree'
  exit 2
}
$bootstrapMutex.ReleaseMutex()

try {
  if ($FromPhase) {
    $idx = [array]::IndexOf($script:Phases, $FromPhase)
    $state = Get-State
    $done = @(@($state.done) | Where-Object {
      [array]::IndexOf($script:Phases, $_) -lt $idx })
    [pscustomobject]@{ done = $done; updated = (Get-Date).ToString('o') } |
      ConvertTo-Json | Set-Content $script:StateFile
    Write-Log "state cleared from phase $FromPhase onward"
  }
  $runners = @{
    bootstrap = { Invoke-Bootstrap }
    services  = { Invoke-Services }
    prepare = { Invoke-Prepare }
    build   = { Invoke-Build }
    package = { Invoke-Package }
  }
  foreach ($phase in $script:Phases) {
    $script:CurrentPhase = $phase
    if (Test-PhaseDone $phase) {
      Write-Log "phase $phase already done; skipping"
      continue
    }
    Write-Status 'RUNNING' "phase $phase"
    Write-Log "=== phase: $phase ==="
    & $runners[$phase]
    Set-PhaseDone $phase
  }
  $script:CurrentPhase = 'done'
  Write-Status 'DONE' "reb-windows-$Version.zip packaged and verified; download it, then Stop (deallocate) or Delete the VM"
  Write-Log "DONE: download $(Join-Path $WorkDir "reb-windows-$Version.zip"), then Stop (deallocate) or Delete the VM"
} catch {
  Write-Status 'FAILED' "$($_.Exception.Message)"
  Write-Log "FAILED in phase $script:CurrentPhase : $($_.Exception.Message)"
  Write-Log 'rerun the same one-liner to resume; completed phases are skipped'
  exit 1
} finally {
  $script:Mutex.ReleaseMutex()
}
