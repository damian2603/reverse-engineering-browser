<#
.SYNOPSIS
  Autonomous Brave Windows build on a fresh Azure VM (reb-brave).

.DESCRIPTION
  Adapted from the proven CircleCI pipeline #4 (.circleci/config.yml):
  git guards -> Node 24 -> brave-core init (Chromium+V8, 1291 Brave
  patches) -> brave_sync.py REB patches+overlay -> prepare -> component
  build -> ZIP. CircleCI proved init/sync/prepare/compile-start on
  VS 18.11 + SDK 10.0.28000 and then died on the Free 1 h job limit
  (2340/94077 actions, zero compile errors). This VM has no job limit;
  D4s_v5 (4 vCPU / 16 GiB) is the same class as windows.medium, so
  expect roughly 11 h of compilation plus ~1 h of installs/init.
  That is an estimate from the CircleCI rate (~140 actions/min).

  The script is resumable: completed phases are recorded in
  C:\reb-build\state.json and skipped on rerun; a rerun during the
  build phase re-enters `pnpm run build`, and ninja resumes from the
  objects already in out\Component. Safe to rerun after any failure.

  Status for humans: C:\reb-build\STATUS.txt (phase, heartbeat, last
  ninja progress line, free disk). Full log: C:\reb-build\bootstrap.log
  plus brave-init.log / brave-build.log next to it. Final artifact:
  C:\reb-build\brave-windows-component.zip (+ .sha256.txt). No token
  lives on this VM, so nothing is uploaded anywhere: download the ZIP
  via RDP copy/paste, `az vm` run-command + Azure Storage, or add an
  NSG rule and serve C:\reb-build yourself. Do not paste tokens here.

  COST SAFEGUARD (portal, cannot be set from inside the guest):
  VM -> Operations -> Auto-shutdown, set e.g. 36 h from now, so a
  forgotten VM cannot burn the whole trial credit. When STATUS.txt
  says DONE or FAILED, download the ZIP/logs, then Stop (deallocate)
  or Delete the VM in the portal - a guest shutdown alone still bills.

  Launch (Azure Run command has a ~90 min cap, so run detached as a
  scheduled task; see docs in the repo / chat for the one-liner).
#>
[CmdletBinding()]
param(
  [string]$RepoUrl = 'https://github.com/damian2603/reverse-engineering-browser.git',
  [string]$Branch = 'windows-port-jaga',
  [string]$Root = 'C:\reb',
  [string]$WorkDir = 'C:\reb-build',
  # Force rerun of phases from this one onward (comma list not needed:
  # state for this and later phases is cleared).
  [ValidateSet('', 'tools', 'clone', 'init', 'sync', 'prepare', 'build', 'package')]
  [string]$FromPhase = '',
  # Stop after this phase (azure_official_build.ps1 -Fresh runs
  # tools..sync here, then builds Release itself - no Component build).
  [ValidateSet('', 'tools', 'clone', 'init', 'sync', 'prepare', 'build', 'package')]
  [string]$ToPhase = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$script:Phases = @('tools', 'clone', 'init', 'sync', 'prepare', 'build', 'package')
$script:StateFile = Join-Path $WorkDir 'state.json'
$script:StatusFile = Join-Path $WorkDir 'STATUS.txt'
$script:LogFile = Join-Path $WorkDir 'bootstrap.log'
$script:CurrentPhase = 'start'
$script:StartedAt = Get-Date

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

function Write-Log([string]$Message) {
  $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
  Write-Host $line
  # Share-safe append with retry: a human tailing the log (Get-Content
  # -Wait) or a second bootstrap instance must never fail the build
  # (2026-12-27: init died on 'bootstrap.log being used by another
  # process' while reporting the real SSL error). Logging is
  # best-effort; the console copy above always survives.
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
    "artifact: $(Join-Path $WorkDir 'brave-windows-component.zip')"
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

function Clear-StateFrom([string]$Phase) {
  $idx = [array]::IndexOf($script:Phases, $Phase)
  $keep = @($script:Phases[0..($idx - 1)] | Where-Object { Test-PhaseDone $_ })
  if ($idx -eq 0) { $keep = @() }
  [pscustomobject]@{ done = $keep; updated = (Get-Date).ToString('o') } |
    ConvertTo-Json | Set-Content $script:StateFile
  Write-Log "state cleared from phase: $Phase (kept: $($keep -join ','))"
}

function Add-MachinePath([string]$Dir) {
  if (-not $Dir -or -not (Test-Path $Dir)) { return }
  $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
  if (($machine -split ';') -notcontains $Dir) {
    [Environment]::SetEnvironmentVariable('Path', "$Dir;$machine", 'Machine')
  }
  if (($env:Path -split ';') -notcontains $Dir) { $env:Path = "$Dir;$env:Path" }
}

function Invoke-Download([string]$Url, [string]$OutFile) {
  Write-Log "download $Url"
  Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
  if (-not (Test-Path $OutFile) -or (Get-Item $OutFile).Length -lt 100KB) {
    throw "download looks wrong: $OutFile"
  }
}

# Run a long process with a heartbeat in STATUS.txt and the log tail in
# bootstrap.log. $CommandLine goes through cmd.exe because corepack /
# pnpm / npm are .cmd shims that Start-Process cannot exec directly
# ("%1 is not a valid Win32 application" - CircleCI, 2026-12-27).
function Invoke-LoggedCommand {
  param(
    [string]$Name,
    [string]$CommandLine,
    [string]$WorkingDirectory,
    [string]$LogBase,
    [int[]]$AllowedExitCodes = @(0)
  )
  $outLog = Join-Path $WorkDir "$LogBase.log"
  $errLog = Join-Path $WorkDir "$LogBase.err.log"
  Write-Log "$Name : cmd /c $CommandLine (cwd $WorkingDirectory)"
  # /s /c with ONE outer-quoted string: Start-Process -ArgumentList
  # @('/c', $CommandLine) re-quotes the command line (it contains
  # spaces), and cmd /c then mangles the inner quotes when the command
  # itself has two quoted paths ("python.exe" ... --receipt "..."):
  # 'The filename, directory name, or volume label syntax is
  # incorrect' (Azure sync --apply, 2026-12-27; dry-run with one
  # quoted path happened to survive). /s makes cmd strip exactly the
  # outer pair and keep the inner quoting intact.
  $proc = Start-Process -FilePath $env:ComSpec `
    -ArgumentList ('/s /c "' + $CommandLine + '"') `
    -WorkingDirectory $WorkingDirectory `
    -NoNewWindow -PassThru `
    -RedirectStandardOutput $outLog -RedirectStandardError $errLog
  # Cache the handle NOW or ExitCode stays $null with -NoNewWindow +
  # redirected output (PowerShell #20400; bit the CircleCI init run).
  $null = $proc.Handle
  $shown = 0
  while (-not $proc.HasExited) {
    Start-Sleep -Seconds 60
    # Tail only: the build log grows to ~100k lines over ~11 h, and
    # reading it whole every minute would burn CPU/RAM on a 4 vCPU box.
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
  if ($AllowedExitCodes -notcontains $code) {
    foreach ($f in @($outLog, $errLog)) {
      Write-Log "--- $f (last 80 lines) ---"
      Get-Content $f -Tail 80 -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Log $_ }
    }
    throw "$Name failed with exit code $code; see $outLog / $errLog"
  }
}

function Get-VsPath {
  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  if (-not (Test-Path $vswhere)) { return $null }
  $path = & $vswhere -latest -products * `
    -requires Microsoft.VisualStudio.Component.VC.ATLMFC `
    -property installationPath
  if ($path) { return ($path | Select-Object -First 1) }
  return $null
}


function Get-SdkIncludeDir([string]$Version) {
  return "${env:ProgramFiles(x86)}\Windows Kits\10\Include\$Version"
}
function Test-SdkVersion([string]$Version) {
  $dir = Get-SdkIncludeDir $Version
  return (Test-Path (Join-Path $dir 'um')) -and
         (Test-Path (Join-Path $dir 'shared')) -and
         (Test-Path (Join-Path $dir 'ucrt'))
}
function Get-InstalledSdkVersions {
  $kits = "${env:ProgramFiles(x86)}\Windows Kits\10\Include"
  if (-not (Test-Path $kits)) { return @() }
  return @(Get-ChildItem $kits -Directory |
    Where-Object { Test-SdkVersion $_.Name } |
    ForEach-Object { $_.Name } | Sort-Object -Descending)
}
function Get-DbgHelpPath {
  return "${env:ProgramFiles(x86)}\Windows Kits\10\Debuggers\x64\dbghelp.dll"
}
function Ensure-DebuggingTools {
  # vs_toolchain.py _CopyDebugger requires dbghelp.dll from the
  # "Debugging Tools for Windows" SDK feature; the VS SDK component
  # does not install it, so build died after prepare on Azure
  # (2026-12-27). Install only that feature from the standalone
  # SDK 10.0.28000 winsdksetup and fail fast if still missing.
  $dbghelp = Get-DbgHelpPath
  if (Test-Path $dbghelp) {
    Write-Log "Debugging Tools present: $dbghelp"
    return
  }
  $setup = Join-Path $WorkDir 'winsdksetup-28000.exe'
  if (-not (Test-Path $setup)) {
    Invoke-Download 'https://download.microsoft.com/download/38ab8f6d-3676-4860-ae84-3361308b9d7f/KIT_BUNDLE_WINDOWSSDK_MEDIACREATION/winsdksetup.exe' $setup
  }
  Write-Log "dbghelp.dll missing; installing Debugging Tools for Windows (SDK 10.0.28000)"
  Invoke-LoggedCommand -Name 'winsdksetup Debugging Tools' `
    -CommandLine "`"$setup`" /features OptionId.WindowsDesktopDebuggers /quiet /norestart /ceip off" `
    -WorkingDirectory $WorkDir -LogBase 'winsdk-debuggers' `
    -AllowedExitCodes @(0, 3010, 1641)
  if (-not (Test-Path $dbghelp)) {
    throw "dbghelp.dll still missing at $dbghelp after winsdksetup; refusing prepare/build"
  }
  Write-Log "Debugging Tools installed: $dbghelp"
}
function Ensure-WindowsSdk {
  # Chromium 157 setup_toolchain expects SDK 10.0.28000.0 (proven on
  # CircleCI); VS --includeRecommended on Azure installed VS without
  # it and build died in setup_toolchain.py on the missing include
  # dir (2026-12-27). Install the SDK component explicitly, verify
  # um/shared/ucrt exist, fall back to 26100 + windows_sdk_version.
  $preferred = '10.0.28000.0'
  if (Test-SdkVersion $preferred) {
    $script:SdkVersion = $preferred
    Write-Log "Windows SDK $preferred present: $(Get-SdkIncludeDir $preferred)"
    Ensure-DebuggingTools
    return $preferred
  }
  $vs = Get-VsPath
  if (-not $vs) { throw 'VS with ATL/MFC not found; cannot add Windows SDK component' }
  $bootstrapper = Join-Path $WorkDir 'vs_BuildTools.exe'
  if (-not (Test-Path $bootstrapper)) {
    Invoke-Download 'https://aka.ms/vs/18/release.ltsc.18.11/vs_BuildTools.exe' $bootstrapper
  }
  foreach ($candidate in @(
      @('10.0.28000.0', 'Microsoft.VisualStudio.Component.Windows11SDK.28000'),
      @('10.0.26100.0', 'Microsoft.VisualStudio.Component.Windows11SDK.26100'))) {
    $version = $candidate[0]; $component = $candidate[1]
    if (Test-SdkVersion $version) { break }
    Write-Log "Windows SDK $version missing; adding VS component $component"
    try {
      Invoke-LoggedCommand -Name "VS add Windows SDK $version" `
        -CommandLine "`"$bootstrapper`" modify --installPath `"$vs`" --quiet --wait --norestart --nocache --add $component" `
        -WorkingDirectory $WorkDir -LogBase "vs-sdk-$version" `
        -AllowedExitCodes @(0, 3010, 1641)
    } catch {
      Write-Log "adding SDK $version failed: $($_.Exception.Message)"
    }
    if (Test-SdkVersion $version) { break }
  }
  $installed = Get-InstalledSdkVersions
  if ($installed.Count -eq 0) {
    throw 'no usable Windows SDK (um/shared/ucrt) after VS modify; refusing prepare/build'
  }
  $script:SdkVersion = if ($installed -contains $preferred) { $preferred } else { $installed[0] }
  Write-Log "Windows SDK selected: $script:SdkVersion (installed: $($installed -join ', '))"
  if ($script:SdkVersion -ne $preferred) {
    Write-Log "WARNING: SDK $preferred unavailable; pinning windows_sdk_version=$script:SdkVersion in gn args"
  }
  Ensure-DebuggingTools
  return $script:SdkVersion
}


function Get-ToolchainMissing {
  # Full Chromium 157 / Brave Windows prerequisite audit (docs:
  # windows_build_instructions.md): VS 2026 + Desktop development
  # with C++ (NativeDesktop) + MFC/ATL + SDK 10.0.28000 + SDK
  # Debugging Tools. The bootstrap installed only the VCTools
  # workload, which can leave DIA SDK / x86 VC libs / redist out,
  # and SDK verification checked Include only - so build died one
  # missing piece at a time (SDK include, then dbghelp.dll,
  # 2026-12-27). Check everything vs_toolchain/setup_toolchain
  # will touch, in one list, before prepare/build.
  $missing = @()
  $vs = Get-VsPath
  if (-not $vs) { return @('VS with ATL/MFC (vswhere)') }
  $msvcRoot = Join-Path $vs 'VC\Tools\MSVC'
  $msvc = Get-ChildItem $msvcRoot -Directory -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending | Select-Object -First 1
  if (-not $msvc) { $missing += 'VC tools (VC\Tools\MSVC\<version>)' }
  else {
    foreach ($rel in @(
        'bin\Hostx64\x64\cl.exe', 'bin\Hostx64\x64\link.exe',
        'bin\Hostx64\x64\lib.exe', 'bin\Hostx64\x64\dumpbin.exe',
        'include\vector', 'lib\x64\msvcprt.lib', 'lib\x86\msvcprt.lib',
        'atlmfc\include\atlbase.h', 'atlmfc\lib\x64\atls.lib',
        'atlmfc\lib\x86\atls.lib')) {
      if (-not (Test-Path (Join-Path $msvc.FullName $rel))) {
        $missing += "VC $rel"
      }
    }
    Write-Log "VC tools: $($msvc.Name) at $($msvc.FullName)"
  }
  foreach ($rel in @('DIA SDK\bin\amd64\msdia140.dll',
                     'DIA SDK\include\dia2.h',
                     'DIA SDK\lib\amd64\diaguids.lib')) {
    if (-not (Test-Path (Join-Path $vs $rel))) { $missing += $rel }
  }
  # Search EVERY redist version, not just the newest directory: VS
  # 18 installs VC\Redist\MSVC\<ver> trees where the newest may hold
  # only onecore/x86 payloads while x64 CRT lives under an older
  # version (2026-12-27 false missing after VS modify). System32
  # copy from a standalone vc_redist install also counts.
  $crtDll = Get-ChildItem (Join-Path $vs 'VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT\msvcp140.dll') `
    -File -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1
  if (-not $crtDll -and (Test-Path "$env:SystemRoot\System32\msvcp140.dll")) {
    $crtDll = Get-Item "$env:SystemRoot\System32\msvcp140.dll"
  }
  if ($crtDll) { Write-Log "VC redist x64 CRT: $($crtDll.FullName)" }
  else { $missing += 'VC redist x64 CRT (msvcp140.dll)' }
  $sdk = $script:SdkVersion
  if (-not $sdk) { $sdk = '10.0.28000.0' }
  $kits = "${env:ProgramFiles(x86)}\Windows Kits\10"
  foreach ($rel in @("Include\$sdk\um\windows.h",
                     "Include\$sdk\shared\winerror.h",
                     "Include\$sdk\ucrt\stdio.h",
                     "Lib\$sdk\um\x64\kernel32.lib",
                     "Lib\$sdk\um\x86\kernel32.lib",
                     "Lib\$sdk\ucrt\x64\ucrt.lib",
                     "bin\$sdk\x64\rc.exe", "bin\$sdk\x64\mt.exe",
                     'Debuggers\x64\dbghelp.dll',
                     'Debuggers\x64\dbgcore.dll',
                     'Debuggers\x64\symsrv.dll',
                     'Debuggers\x64\cdb.exe')) {
    if (-not (Test-Path (Join-Path $kits $rel))) { $missing += "SDK $rel" }
  }
  return $missing
}

function Ensure-ToolchainPrereqs {
  $missing = @(Get-ToolchainMissing)
  if ($missing.Count -eq 0) {
    Write-Log 'toolchain prerequisites OK: VC tools x64+x86, ATL/MFC, DIA SDK, VC redist, SDK include/lib/bin, Debugging Tools'
    return
  }
  Write-Log "toolchain prerequisites missing: $($missing -join '; ')"
  $vs = Get-VsPath
  if ($vs) {
    $bootstrapper = Join-Path $WorkDir 'vs_BuildTools.exe'
    if (-not (Test-Path $bootstrapper)) {
      Invoke-Download 'https://aka.ms/vs/18/release.ltsc.18.11/vs_BuildTools.exe' $bootstrapper
    }
    # NativeDesktop is the documented Chromium workload; VCTools
    # alone is what left pieces out. Modify is idempotent.
    Invoke-LoggedCommand -Name 'VS modify NativeDesktop+ATLMFC+SDK' `
      -CommandLine "`"$bootstrapper`" modify --installPath `"$vs`" --quiet --wait --norestart --nocache --add Microsoft.VisualStudio.Workload.NativeDesktop --add Microsoft.VisualStudio.Component.VC.ATLMFC --add Microsoft.VisualStudio.Component.Windows11SDK.28000 --add Microsoft.VisualStudio.Component.VC.Redist.14.Latest --includeRecommended" `
      -WorkingDirectory $WorkDir -LogBase 'vs-nativedesktop' `
      -AllowedExitCodes @(0, 3010, 1641)
    Ensure-DebuggingTools
  }
  $missing = @(Get-ToolchainMissing)
  if ($missing -contains 'VC redist x64 CRT (msvcp140.dll)') {
    # VS modify did not lay down the redist payload; standalone
    # vc_redist installs msvcp140.dll into System32.
    $redistExe = Join-Path $WorkDir 'vc_redist.x64.exe'
    if (-not (Test-Path $redistExe)) {
      Invoke-Download 'https://aka.ms/vs/18/release/vc_redist.x64.exe' $redistExe
    }
    Invoke-LoggedCommand -Name 'VC redist x64 install' `
      -CommandLine "`"$redistExe`" /install /quiet /norestart" `
      -WorkingDirectory $WorkDir -LogBase 'vc-redist' `
      -AllowedExitCodes @(0, 3010, 1641, 1638)
    $missing = @(Get-ToolchainMissing)
  }
  if ($missing.Count -gt 0) {
    throw "toolchain prerequisites still missing after VS modify: $($missing -join '; ')"
  }
  Write-Log 'toolchain prerequisites OK after VS modify'
}

function Test-HostTools {
  # Host tools are skipped with the tools phase on rerun; verify
  # versions every run so a half-installed tool fails fast here,
  # not inside pnpm/gclient hours later. Tree tools (clang/lld/gn/
  # ninja/siso/rust) come from depot_tools/gclient hooks during
  # init and are only warned about: their exact paths are Brave's
  # layout, not a host prerequisite.
  $git = 'C:\Program Files\Git\cmd\git.exe'
  if (-not (Test-Path $git)) { throw 'git.exe missing; rerun -FromPhase tools' }
  $gitVer = (& $git --version)
  if ($gitVer -notmatch 'git version (2\.(4[1-9]|[5-9][0-9])|[3-9]\.)') {
    throw "git >= 2.41 required by depot_tools; found $gitVer"
  }
  if (-not (Test-Path $script:Python)) {
    throw 'C:\Python312\python.exe missing; rerun -FromPhase tools'
  }
  $nodeDir = Get-ChildItem 'C:\reb-tools' -Directory -Filter 'node-v24*-win-x64' `
    -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $nodeDir) { throw 'Node 24 missing under C:\reb-tools; rerun -FromPhase tools' }
  $nodeVer = (& (Join-Path $nodeDir.FullName 'node.exe') --version)
  if ($nodeVer -notmatch '^v24\.(1[6-9]|[2-9][0-9])\.') {
    throw "Node >=24.16 <25 required by Brave; found $nodeVer"
  }
  if (-not (Test-Path (Join-Path $nodeDir.FullName 'corepack.cmd'))) {
    throw 'corepack.cmd missing next to node.exe'
  }
  $longPaths = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' `
    -Name LongPathsEnabled -ErrorAction SilentlyContinue).LongPathsEnabled
  if ($longPaths -ne 1) { throw 'LongPathsEnabled != 1; Chromium checkout needs long paths' }
  $unlock = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' `
    -Name AllowDevelopmentWithoutDevLicense -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense
  if ($unlock -ne 1) { throw 'Developer Mode not enabled (AppModelUnlock); symlink creation would fail' }
  $fs = (Get-Volume -DriveLetter C -ErrorAction SilentlyContinue).FileSystem
  if ($fs -and $fs -ne 'NTFS') { throw "C: is $fs; Chromium requires NTFS" }
  Write-Log "host tools OK: $gitVer, python $(& $script:Python --version), node $nodeVer, long paths + dev mode on, C: $fs"
  $src = Join-Path $Root 'browser\worktree\src'
  if (Test-Path $src) {
    foreach ($rel in @('third_party\llvm-build\Release+Asserts\bin\clang-cl.exe',
                       'third_party\llvm-build\Release+Asserts\bin\lld-link.exe',
                       'buildtools\win\gn.exe')) {
      if (-not (Test-Path (Join-Path $src $rel))) {
        Write-Log "WARNING: tree tool not present yet (init/gclient hooks fetch it): $rel"
      }
    }
  }
}

function Test-CaBundle([string]$Path) {
  if (-not (Test-Path $Path)) { return $false }
  $item = Get-Item $Path
  if ($item.Length -lt 100KB) { return $false }
  $count = [regex]::Matches([IO.File]::ReadAllText($Path),
    '-----BEGIN CERTIFICATE-----').Count
  Write-Log "CA bundle $Path : $($item.Length) bytes, $count certificates"
  return ($count -gt 100)
}

function Set-SslCertEnv {
  # depot_tools vpython ships a bare CPython with no certifi and no
  # Windows-store integration, so install_extra_deps.py died with
  # CERTIFICATE_VERIFY_FAILED (unable to get local issuer) on the
  # fresh WS2025 image (2026-12-27). Exporting the Windows root
  # store to windows-roots.pem was NOT enough (same failure on the
  # rerun): the fresh image store is too thin. Primary source is
  # now the Mozilla CA bundle from curl.se, validated by size and
  # certificate count; Windows roots and certifi stay as fallbacks.
  # Env is inherited by pnpm -> sync.ts -> vpython children.
  $pem = Join-Path $WorkDir 'cacert.pem'
  $tmp = "$pem.download"
  try {
    Invoke-WebRequest -UseBasicParsing `
      -Uri 'https://curl.se/ca/cacert.pem' -OutFile $tmp `
      -ErrorAction Stop
    if (Test-CaBundle $tmp) {
      Move-Item $tmp $pem -Force
    } else {
      Write-Log 'downloaded cacert.pem failed validation; discarding'
      Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
  } catch { Write-Log "cacert.pem download failed: $_" }
  if (-not (Test-CaBundle $pem)) {
    $pem = Join-Path $WorkDir 'windows-roots.pem'
    try {
      $certs = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction Stop
      $sb = [Text.StringBuilder]::new()
      foreach ($c in $certs) {
        [void]$sb.AppendLine('-----BEGIN CERTIFICATE-----')
        [void]$sb.AppendLine([Convert]::ToBase64String($c.RawData,
          [Base64FormattingOptions]::InsertLineBreaks))
        [void]$sb.AppendLine('-----END CERTIFICATE-----')
      }
      if ($certs.Count -gt 0) {
        [IO.File]::WriteAllText($pem, $sb.ToString())
      }
    } catch { Write-Log "root store export failed: $_" }
  }
  if (-not (Test-Path $pem)) {
    $py = 'C:\Python312\python.exe'
    if (Test-Path $py) {
      & $py -m pip install --quiet certifi 2>$null
      $found = & $py -c "import certifi; print(certifi.where())" 2>$null
      if ($found -and (Test-Path $found)) { $pem = $found }
    }
  }
  if (Test-Path $pem) {
    $env:SSL_CERT_FILE = $pem
    $env:REQUESTS_CA_BUNDLE = $pem
    [Environment]::SetEnvironmentVariable('SSL_CERT_FILE', $pem, 'Machine')
    [Environment]::SetEnvironmentVariable('REQUESTS_CA_BUNDLE', $pem, 'Machine')
    Write-Log "SSL_CERT_FILE=$pem"
    # Prove the bundle works for a bare urllib client before init
    # spends minutes discovering otherwise. Non-fatal: log only.
    $py = 'C:\Python312\python.exe'
    if (Test-Path $py) {
      $probe = "import ssl,urllib.request;ctx=ssl.create_default_context();urllib.request.urlopen('https://curl.se/',context=ctx,timeout=30).read(1);print('urllib TLS OK')"
      $out = & $py -c $probe 2>&1
      Write-Log "urllib TLS probe: $out"
    }
  } else {
    Write-Log 'WARNING: no CA bundle available; HTTPS from vpython may fail'
  }
  # Refresh root certs from Windows Update as belt-and-braces.
  try { & certutil.exe -generateSSTFromWU (Join-Path $WorkDir 'roots.sst') | Out-Null } catch { }
}

function Protect-LongBuild {
  # An ~11 h build must not be killed by sleep, Windows Update reboot
  # or a too-small pagefile at the final lld link (16 GiB RAM).
  powercfg /change standby-timeout-ac 0 2>$null
  powercfg /change hibernate-timeout-ac 0 2>$null
  try {
    $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    if (-not (Test-Path $wu)) { New-Item -Path $wu -Force | Out-Null }
    Set-ItemProperty $wu -Name NoAutoRebootWithLoggedOnUsers -Value 1 -Type DWord
    Set-ItemProperty $wu -Name NoAutoUpdate -Value 1 -Type DWord
  } catch { Write-Log "Windows Update guard skipped: $($_.Exception.Message)" }
  try {
    $cs = Get-CimInstance Win32_ComputerSystem
    if (-not $cs.AutomaticManagedPagefile) {
      Set-CimInstance $cs -Property @{ AutomaticManagedPagefile = $true } | Out-Null
      Write-Log 'pagefile set to system-managed (link OOM guard)'
    }
    # Verify actual commit headroom, not just the setting: metagen died
    # with clang exit 1 and no error: line at 20427/84118, the classic
    # OOM signature on 16 GiB. Log RAM/pagefile so a repeat is provable.
    $os = Get-CimInstance Win32_OperatingSystem
    $pf = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue)
    $pfAlloc = ($pf | Measure-Object -Property AllocatedBaseSize -Sum).Sum
    $pfUsed = ($pf | Measure-Object -Property CurrentUsage -Sum).Sum
    Write-Log ("memory: RAM {0} GiB total / {1} GiB free, virtual {2} GiB, pagefile allocated {3} MiB used {4} MiB, automatic={5}" -f `
      [math]::Round($os.TotalVisibleMemorySize/1MB,1), [math]::Round($os.FreePhysicalMemory/1MB,1), `
      [math]::Round($os.TotalVirtualMemorySize/1MB,1), $pfAlloc, $pfUsed, $cs.AutomaticManagedPagefile)
    if (-not $pf -or $pfAlloc -lt 8192) {
      Write-Log 'WARNING: pagefile allocated < 8 GiB; system-managed grows on demand, SISO local=2 is the primary OOM guard'
    }
  } catch { Write-Log "pagefile guard skipped: $($_.Exception.Message)" }
  foreach ($dir in @($Root, $WorkDir)) {
    try { Add-MpPreference -ExclusionPath $dir -ErrorAction Stop } catch { }
  }
}

function Set-BuildEnv {
  Protect-LongBuild
  Set-SslCertEnv
  $env:DEPOT_TOOLS_WIN_TOOLCHAIN = '0'
  $env:DEPOT_TOOLS_UPDATE = '0'
  # 4 vCPU / 16 GiB: local=4 OOM-killed metagen harvest-driver at
  # 20427/84118 (clang exit 1, no error: line). Halve parallelism for
  # resume; ninja keeps the 20k done actions, only speed drops.
  $env:SISO_LIMITS = 'local=4'  # metagen failure was deterministic, not OOM
  $vs = Get-VsPath
  if (-not $vs) {
    throw 'VS with ATL/MFC not found (vswhere); gn toolchain detection would fail obscurely'
  }
  [void](Ensure-WindowsSdk)
  Ensure-ToolchainPrereqs
  Test-HostTools
  if ($vs) {
    # Chromium 157 toolchain detection keys off vs2022_install even
    # though the proven install is VS 18.11 (CircleCI pipeline #4).
    $env:vs2022_install = $vs
    $env:vs2026_install = $vs
    [Environment]::SetEnvironmentVariable('vs2022_install', $vs, 'Machine')
    [Environment]::SetEnvironmentVariable('vs2026_install', $vs, 'Machine')
  }
  foreach ($k in @('DEPOT_TOOLS_WIN_TOOLCHAIN', 'DEPOT_TOOLS_UPDATE', 'SISO_LIMITS')) {
    [Environment]::SetEnvironmentVariable($k, (Get-Item "env:$k").Value, 'Machine')
  }
}

# ---------------------------------------------------------------- tools
function Install-Tools {
  # Expand C: to the full 256 GiB disk (image partition is 127 GiB).
  try {
    $part = Get-Partition -DriveLetter C
    $max = (Get-PartitionSupportedSize -DriveLetter C).SizeMax
    if ($part.Size -lt $max) {
      Resize-Partition -DriveLetter C -Size $max
      Write-Log "C: partition expanded to $([math]::Round($max/1GB)) GiB"
    }
  } catch { Write-Log "partition expand skipped: $($_.Exception.Message)" }
  Write-Log "free on C: $(Get-FreeGiB) GiB"

  powercfg /hibernate off 2>$null
  powercfg /setactive SCHEME_MIN 2>$null  # high performance
  try {
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' `
      -Name LongPathsEnabled -Value 1 -ErrorAction Stop
  } catch { Write-Log 'LongPathsEnabled not set (continuing)' }
  foreach ($dir in @($Root, $WorkDir)) {
    try {
      Add-MpPreference -ExclusionPath $dir -ErrorAction Stop
      Write-Log "Defender exclusion added for $dir"
    } catch { Write-Log "Defender exclusion refused for ${dir}: $($_.Exception.Message)" }
  }

  # Git for Windows (pinned; depot_tools needs git >= 2.41).
  $gitExe = 'C:\Program Files\Git\cmd\git.exe'
  if (-not (Test-Path $gitExe)) {
    $installer = Join-Path $WorkDir 'Git-2.47.1-64-bit.exe'
    Invoke-Download 'https://github.com/git-for-windows/git/releases/download/v2.47.1.windows.1/Git-2.47.1-64-bit.exe' $installer
    $p = Start-Process $installer -ArgumentList @(
      '/VERYSILENT', '/NORESTART', '/NOCANCEL', '/SP-',
      '/COMPONENTS=icons,ext\reg\shellhere,assoc,assoc_sh') -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Git install failed: $($p.ExitCode)" }
  }
  Add-MachinePath 'C:\Program Files\Git\cmd'
  Write-Log "git: $(git --version)"

  # Python 3.12 for scripts/brave_sync.py (fresh WS2025 has none; the
  # Microsoft Store stub must never be picked up, hence explicit path).
  $script:Python = 'C:\Python312\python.exe'
  if (-not (Test-Path $script:Python)) {
    $installer = Join-Path $WorkDir 'python-3.12.8-amd64.exe'
    Invoke-Download 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe' $installer
    $p = Start-Process $installer -ArgumentList @(
      '/quiet', 'InstallAllUsers=1', 'TargetDir=C:\Python312',
      'PrependPath=0', 'Include_test=0') -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Python install failed: $($p.ExitCode)" }
  }
  Add-MachinePath 'C:\Python312'
  Write-Log "python: $(& $script:Python --version)"

  # Node 24 LTS + corepack (Brave needs >=24.16 <25), same as CircleCI.
  $nodeDir = Get-ChildItem 'C:\reb-tools' -Directory -Filter 'node-v24*-win-x64' `
    -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $nodeDir) {
    $index = Invoke-RestMethod 'https://nodejs.org/dist/index.json'
    $version = ($index | Where-Object { $_.version -like 'v24.*' } |
      Select-Object -First 1).version.TrimStart('v')
    Write-Log "installing Node $version"
    $zip = Join-Path $WorkDir "node-v$version-win-x64.zip"
    Invoke-Download "https://nodejs.org/dist/v$version/node-v$version-win-x64.zip" $zip
    Expand-Archive $zip -DestinationPath 'C:\reb-tools' -Force
    $nodeDir = Get-Item "C:\reb-tools\node-v$version-win-x64"
  }
  Add-MachinePath $nodeDir.FullName
  Write-Log "node: $(node --version)"
  if (-not (Get-Command corepack -ErrorAction SilentlyContinue)) {
    npm install -g corepack
    if ($LASTEXITCODE -ne 0) { throw 'corepack install failed' }
  }
  corepack enable
  Write-Log "corepack: $(corepack --version), pnpm: $(corepack pnpm --version)"

  # Visual Studio 2026 LTSC 18.11 Build Tools - the exact line proven
  # on CircleCI (18.11.12315.225 + SDK 10.0.28000 + ATL/MFC passed
  # init, sync, prepare and compile start). VCTools workload +
  # ATLMFC + recommended (Windows SDK) mirrors Chromium's documented
  # installer arguments. This is the long install (~20-40 min).
  if (-not (Get-VsPath)) {
    $bootstrapper = Join-Path $WorkDir 'vs_BuildTools.exe'
    Invoke-Download 'https://aka.ms/vs/18/release.ltsc.18.11/vs_BuildTools.exe' $bootstrapper
    Invoke-LoggedCommand -Name 'VS2026 BuildTools install' `
      -CommandLine "`"$bootstrapper`" --quiet --wait --norestart --nocache --add Microsoft.VisualStudio.Workload.NativeDesktop --add Microsoft.VisualStudio.Component.VC.ATLMFC --add Microsoft.VisualStudio.Component.Windows11SDK.28000 --add Microsoft.VisualStudio.Component.VC.Redist.14.Latest --includeRecommended" `
      -WorkingDirectory $WorkDir -LogBase 'vs-install' `
      -AllowedExitCodes @(0, 3010, 1641)  # 3010/1641: reboot advised, install complete
  }
  $vs = Get-VsPath
  if (-not $vs) { throw 'VS with ATL/MFC not found after install (vswhere)' }
  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  Write-Log "VS: $vs $(& $vswhere -latest -products * -property installationVersion)"
  [void](Ensure-WindowsSdk)
  Set-BuildEnv
  Write-Log "free on C after tools: $(Get-FreeGiB) GiB"
  if ((Get-FreeGiB) -lt 100) {
    throw "only $(Get-FreeGiB) GiB free after tools; Brave gate is 100 GiB"
  }
}

# ---------------------------------------------------------------- clone
function Invoke-Clone {
  # Global guards BEFORE any clone: brave-core, depot_tools, Chromium
  # and V8 are all cloned fresh by pnpm init / gclient and inherit only
  # the global config. autocrlf/filemode conversion made the first
  # CircleCI init die in git reset over every Brave-patched file.
  foreach ($pair in @(
    @('core.autocrlf', 'false'), @('core.filemode', 'false'),
    @('core.longpaths', 'true'), @('core.fscache', 'true'),
    @('core.preloadindex', 'true'),
    @('depot-tools.allowGlobalGitConfig', 'false')
  )) {
    git config --global $pair[0] $pair[1]
    $value = git config --global --get $pair[0]
    if ($value -ne $pair[1]) { throw "git guard $($pair[0]) is '$value'" }
    Write-Log "git guard $($pair[0])=$value"
  }

  if (Test-Path (Join-Path $Root '.git')) {
    Write-Log "repo exists at $Root; updating to origin/$Branch (untracked browser\worktree kept)"
    git -C $Root fetch --quiet --depth 1 origin $Branch
    if ($LASTEXITCODE -ne 0) { throw 'repo fetch failed' }
    git -C $Root checkout --quiet -B $Branch FETCH_HEAD
    if ($LASTEXITCODE -ne 0) { throw 'repo checkout failed' }
    git -C $Root reset --hard --quiet FETCH_HEAD
  } else {
    git clone --quiet --depth 1 --branch $Branch $RepoUrl $Root
    if ($LASTEXITCODE -ne 0) { throw 'repo clone failed' }
  }
  Write-Log "repo head: $(git -C $Root rev-parse --short HEAD) on $Branch"

  # Patch/overlay bytes must be LF or git apply fails on context lines
  # (.gitattributes pins *.patch to eol=lf; verify, do not assume).
  $crlf = @(Get-ChildItem (Join-Path $Root 'browser\integration\brave\patches') `
    -Recurse -Filter '*.patch' |
    Where-Object { [IO.File]::ReadAllText($_.FullName).Contains("`r`n") })
  if ($crlf.Count -gt 0) { throw "patch files contain CRLF: $($crlf[0].FullName)" }
  Write-Log 'patch stack is LF-clean'
  Invoke-LoggedCommand -Name 'brave_sync.py --pins' `
    -CommandLine "`"$script:Python`" scripts\brave_sync.py --pins" `
    -WorkingDirectory $Root -LogBase 'brave-sync-pins'
}

# ----------------------------------------------------------------- init
function Invoke-BraveInit {
  Set-BuildEnv
  $braveDir = Join-Path $Root 'browser\worktree\src\brave'
  $braveRev = (Get-Content (Join-Path $Root 'browser\config\brave-core.rev') -Raw).Trim()
  $depotRev = (Get-Content (Join-Path $Root 'browser\config\depot_tools.rev') -Raw).Trim()
  if ($depotRev -notmatch '^[0-9a-f]{40}$') { throw 'depot_tools.rev must name a full commit' }

  $nodeVersion = (node -p 'process.versions.node')
  $parts = $nodeVersion.Split('.')
  if ([int]$parts[0] -ne 24 -or [int]$parts[1] -lt 16) {
    throw "Brave needs Node.js >=24.16.0 <25; found $nodeVersion"
  }

  New-Item -ItemType Directory -Force -Path (Split-Path $braveDir) | Out-Null
  if (-not (Test-Path (Join-Path $braveDir '.git'))) {
    git -C (Split-Path $braveDir) init -q brave
    git -C $braveDir remote add origin https://github.com/brave/brave-core.git
  }
  git -C $braveDir config core.autocrlf false
  git -C $braveDir config core.filemode false
  git -C $braveDir config core.longpaths true
  $fetchRef = $braveRev
  if ($braveRev -match '^v[0-9]+\.[0-9]+\.[0-9]+$') {
    $fetchRef = "refs/tags/${braveRev}:refs/tags/${braveRev}"
  }
  git -C $braveDir fetch --quiet --depth 1 origin $fetchRef
  if ($LASTEXITCODE -ne 0) { throw 'brave-core fetch failed' }
  git -C $braveDir checkout --quiet --detach 'FETCH_HEAD^{commit}'
  if ($LASTEXITCODE -ne 0) { throw 'brave-core checkout failed' }
  Write-Log "brave-core $braveRev at $braveDir"

  $envFile = Join-Path $braveDir '.env'
  foreach ($setting in @("projects_depot_tools_revision=$depotRev", 'lean_sync=true')) {
    $key = $setting.Split('=')[0]
    $existing = @()
    if (Test-Path $envFile) {
      $existing = @(Get-Content $envFile | Where-Object { $_ -like "$key=*" })
    }
    if ($existing -and $existing -notcontains $setting) {
      throw ".env sets a different $key : $existing (expected $setting)"
    }
    if (-not $existing) { Add-Content -Path $envFile -Value $setting }
  }

  $initPatches = Get-ChildItem (Join-Path $Root 'browser\integration\brave\patches\init\*.patch') `
    -ErrorAction SilentlyContinue | Sort-Object Name
  foreach ($patch in $initPatches) {
    git -C $braveDir apply --reverse --check $patch.FullName 2>$null
    if ($LASTEXITCODE -eq 0) { Write-Log "init patch already applied: $($patch.Name)"; continue }
    git -C $braveDir apply --check $patch.FullName
    if ($LASTEXITCODE -ne 0) { throw "pre-initialization patch does not apply: $($patch.Name)" }
    git -C $braveDir apply $patch.FullName
    if ($LASTEXITCODE -ne 0) { throw "pre-initialization patch failed: $($patch.Name)" }
    Write-Log "applied pre-initialization patch $($patch.Name)"
  }

  # Brave's GitPatcher resets every patched Chromium file with one
  # `git checkout <all paths>` wrapped in cmd /c (8191-char limit);
  # a fresh init (>1000 paths) always fails that reset. Chunk it.
  # Fail closed if the pinned brave-core shape changes. Idempotent:
  # on rerun the already-chunked shape is accepted.
  $patcher = Join-Path $braveDir 'build\commands\lib\gitPatcher.js'
  $patcherText = Get-Content $patcher -Raw
  $resetOld = "  resetRepoFiles(filePaths) {`n    return util.runGitAsync(this.repoPath, ['checkout', ...filePaths])`n  }"
  if ($patcherText.Contains('async resetRepoFiles')) {
    Write-Log 'gitPatcher reset already chunked'
  } elseif ($patcherText.Contains($resetOld)) {
    $resetNew = @(
      '  async resetRepoFiles(filePaths) {',
      '    let batch = []',
      '    let length = 0',
      '    for (const filePath of filePaths) {',
      '      if (batch.length && length + filePath.length > 6000) {',
      '        await util.runGitAsync(this.repoPath, [''checkout'', ''--'', ...batch])',
      '        batch = []',
      '        length = 0',
      '      }',
      '      batch.push(filePath)',
      '      length += filePath.length + 1',
      '    }',
      '    if (batch.length) {',
      '      await util.runGitAsync(this.repoPath, [''checkout'', ''--'', ...batch])',
      '    }',
      '  }'
    ) -join "`n"
    Set-Content -Path $patcher -Value $patcherText.Replace($resetOld, $resetNew) -NoNewline
    Write-Log 'chunked gitPatcher resetRepoFiles for cmd.exe limit'
  } else {
    throw 'gitPatcher resetRepoFiles shape changed; update the chunking patch'
  }

  # Chromium must become its own repository at browser\worktree\src;
  # without this ceiling git can mistake this repo for the checkout.
  $env:GIT_CEILING_DIRECTORIES = $Root
  Invoke-LoggedCommand -Name 'brave init (pnpm run init)' `
    -CommandLine 'corepack pnpm run init --target_os=win --target_arch=x64 --no-history' `
    -WorkingDirectory $braveDir -LogBase 'brave-init'
}

# ----------------------------------------------------------------- sync
function Invoke-Sync {
  Set-BuildEnv
  # Clone phase is skipped on rerun, so refresh repo scripts here or a
  # pushed brave_sync/contract fix never reaches this VM. Untracked
  # browser\worktree (the Brave checkout) is kept by reset --hard.
  git -C $Root fetch --quiet --depth 1 origin $Branch
  if ($LASTEXITCODE -ne 0) { throw 'repo fetch failed before sync' }
  git -C $Root reset --hard --quiet FETCH_HEAD
  Write-Log "repo head before sync: $(git -C $Root rev-parse --short HEAD)"
  # Never pipe a native command's stderr through PowerShell here:
  # PS 5.1 wraps each stderr line in an ErrorRecord and, with
  # $ErrorActionPreference='Stop', the FIRST traceback line becomes a
  # terminating error - the real failure is truncated to
  # 'Traceback (most recent call last):' and stderr is lost
  # (Azure sync, 2026-12-27). Invoke-LoggedCommand redirects to
  # brave-sync.log / brave-sync.err.log and logs both tails.
  Invoke-LoggedCommand -Name 'brave_sync dry-run' `
    -CommandLine "`"$script:Python`" scripts\brave_sync.py" `
    -WorkingDirectory $Root -LogBase 'brave-sync-dry'
  New-Item -ItemType Directory -Force -Path (Join-Path $Root 'build') | Out-Null
  $receipt = Join-Path $WorkDir 'brave-sync-receipt.json'
  Invoke-LoggedCommand -Name 'brave_sync --apply' `
    -CommandLine "`"$script:Python`" scripts\brave_sync.py --apply --receipt `"$receipt`"" `
    -WorkingDirectory $Root -LogBase 'brave-sync'
}

# -------------------------------------------------------------- prepare
function Invoke-Prepare {
  Set-BuildEnv
  $braveDir = Join-Path $Root 'browser\worktree\src\brave'
  # No '--' separator: pnpm forwards it to build.ts on Azure's pnpm
  # ("too many arguments: expected 1, got 4"); same form as build phase.
  Invoke-LoggedCommand -Name 'brave prepare' `
    -CommandLine 'corepack pnpm run build Component --target_os=win --target_arch=x64 --prepare_only' `
    -WorkingDirectory $braveDir -LogBase 'brave-prepare'
  # Pinned brave-core v1.99.57 --prepare_only returns after branding,
  # BEFORE gn gen: no out dir, no args.gn (CircleCI job 6). Pre-seed
  # args.gn with the exact args_generated.gni import plus
  # symbol_level=0 overrides after it; the build step's gn gen then
  # preserves it. Component means is_debug=false in pinned buildArgs.
  $outPath = Join-Path $Root 'browser\worktree\src\out\Component'
  New-Item -ItemType Directory -Force -Path $outPath | Out-Null
  $argsGn = Join-Path $outPath 'args.gn'
  if (Test-Path $argsGn) {
    $text = Get-Content $argsGn -Raw
    if (-not $text.Contains('args_generated.gni')) {
      throw "existing args.gn lacks the args_generated.gni import: $argsGn"
    }
    # A partial build's gn gen may have rewritten args.gn without the
    # symbol overrides; without them the out dir balloons with PDBs.
    $overrides = @('symbol_level = 0', 'blink_symbol_level = 0',
                   'v8_symbol_level = 0', 'v8_use_metagen = false')
    if ($script:SdkVersion -and $script:SdkVersion -ne '10.0.28000.0') {
      $overrides += "windows_sdk_version = `"$script:SdkVersion`""
    }
    foreach ($line in $overrides) {
      if (-not $text.Contains($line)) {
        Add-Content -Path $argsGn -Value $line
        Write-Log "appended missing override to args.gn: $line"
      }
    }
    Write-Log 'args.gn already seeded; keeping it'
  } else {
    @(
      '# Pre-seeded by azure_bootstrap.ps1: import must stay, overrides after it.',
      'import("//out/Component/args_generated.gni")',
      'symbol_level = 0',
      'blink_symbol_level = 0',
      'v8_symbol_level = 0',
      # metagen harvest-driver clang exits 1 deterministically on this
      # VM (no error: lines); Torque path generates instance types.
      'v8_use_metagen = false'
    ) + $(if ($script:SdkVersion -and $script:SdkVersion -ne '10.0.28000.0') {
      "windows_sdk_version = `"$script:SdkVersion`""
    }) | Set-Content -Path $argsGn
    Write-Log "seeded $argsGn"
  }
  Get-Content $argsGn | ForEach-Object { Write-Log "args.gn: $_" }
}

# ---------------------------------------------------------------- build
function Invoke-Build {
  Set-BuildEnv
  # Fetch + resync before resuming: a patch fix pushed after the sync
  # phase (e.g. dllexport-on-member in v8 isolate.h/reb-host-inputs.h,
  # Azure 2026-12-27) must reach the worktree, or ninja resumes into
  # the same compile errors. Textual fixups first make the tree match
  # the corrected patches so brave_sync sees an applied stack.
  git -C $Root fetch --quiet --depth 1 origin $Branch
  if ($LASTEXITCODE -ne 0) { throw 'repo fetch failed before build resume' }
  git -C $Root reset --hard --quiet FETCH_HEAD
  Write-Log "repo head before build resume: $(git -C $Root rev-parse --short HEAD)"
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
        Write-Log "dllexport fixup applied: $($f[0]) $($f[2])"
      }
    }
  }
  # No brave_sync resync on resume: the repo stack may have gained new
  # patches (0034/0035 live-wasm) that are not in this tree, and sync
  # refuses a non-prefix stack. Textual fixups above are the only
  # worktree change; ninja resumes against the tree as synced.
  Write-Log 'skipping brave_sync resync on build resume (stack may have grown); fixups only'
  # Overlay fixes pushed after sync (e.g. native_local_ipc_client.cc
  # exit-time destructors / unsafe buffers / span signature, Azure
  # 2026-12-28) must reach the worktree: copy the overlay component
  # tree over src\brave\components. New unreferenced files are inert;
  # the patch stack itself is not re-applied.
  $overlaySrc = Join-Path $Root 'browser\integration\brave\overlay\components\reverse_engineering_browser'
  $overlayDst = Join-Path $Root 'browser\worktree\src\brave\components\reverse_engineering_browser'
  if ((Test-Path $overlaySrc) -and (Test-Path $overlayDst)) {
    Copy-Item -Path (Join-Path $overlaySrc '*') -Destination $overlayDst -Recurse -Force
    Write-Log 'overlay copy applied to worktree on build resume'
  }
  if ((Get-FreeGiB) -lt 40) {
    throw "only $(Get-FreeGiB) GiB free before build; component out needs ~30-50 GiB"
  }
  $argsGn = Join-Path $Root 'browser\worktree\src\out\Component\args.gn'
  if (-not (Test-Path $argsGn)) { throw "args.gn missing before build: $argsGn (rerun -FromPhase prepare)" }
  $argsText = Get-Content $argsGn -Raw
  if ($argsText -match 'is_debug\s*=\s*true') { throw 'args.gn sets is_debug=true; refusing a debug build' }
  if (-not $argsText.Contains('v8_use_metagen = false')) {
    Add-Content -Path $argsGn -Value 'v8_use_metagen = false'
    Write-Log 'appended v8_use_metagen = false to args.gn (metagen harvest-driver clang exit 1, deterministic)'
  }
  Write-Log "build preflight: $(Get-FreeGiB) GiB free, SISO_LIMITS=$env:SISO_LIMITS, vs=$env:vs2022_install"
  $braveDir = Join-Path $Root 'browser\worktree\src\brave'
  # No '--' separator: through cmd.exe pnpm forwards it literally to
  # build.ts (CircleCI job 9). Rerun = ninja resume from out\Component.
  $buildCmd = 'corepack pnpm run build Component --target_os=win --target_arch=x64 --gn symbol_level:0 --gn blink_symbol_level:0 --gn v8_symbol_level:0 --gn v8_use_metagen:false'
  if ($script:SdkVersion -and $script:SdkVersion -ne '10.0.28000.0') {
    $buildCmd += " --gn windows_sdk_version:`"$script:SdkVersion`""
  }
  Invoke-LoggedCommand -Name 'brave build (pnpm run build Component)' `
    -CommandLine $buildCmd `
    -WorkingDirectory $braveDir -LogBase 'brave-build'
  $exe = Join-Path $Root 'browser\worktree\src\out\Component\brave.exe'
  if (-not (Test-Path $exe)) { throw "build finished but brave.exe missing at $exe" }
  Write-Log "built $exe"
}

# -------------------------------------------------------------- package
function Invoke-Package {
  $out = Join-Path $Root 'browser\worktree\src\out\Component'
  $stage = Join-Path $WorkDir 'brave-windows-component'
  if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
  New-Item -ItemType Directory -Force -Path $stage | Out-Null
  foreach ($pattern in @('*.exe', '*.dll', '*.pak', '*.dat', '*.bin', '*.json', '*.manifest')) {
    Copy-Item (Join-Path $out $pattern) $stage -ErrorAction SilentlyContinue
  }
  foreach ($dir in @('locales', 'swiftshader', 'angledata', 'MEIPreload',
                     'PrivacySandboxAttestationsPreloaded', 'segmentation_platform',
                     'hyphen-data', 'ZxcvbnData', 'FirstPartySetsPreloaded',
                     'WidevineCdm', 'on_device_model')) {
    if (Test-Path (Join-Path $out $dir)) {
      Copy-Item (Join-Path $out $dir) $stage -Recurse
    }
  }
  $receipt = Join-Path $WorkDir 'brave-sync-receipt.json'
  if (Test-Path $receipt) { Copy-Item $receipt $stage }
  foreach ($required in @('brave.exe', 'chrome.dll', 'resources.pak')) {
    if (-not (Test-Path (Join-Path $stage $required))) {
      throw "$required missing from package stage (incomplete component build?)"
    }
  }
  # brave.exe SxS dependentAssembly manifest (<version>.manifest);
  # without it brave.exe fails to start with WinError 14001.
  if (-not @(Get-ChildItem $stage -Filter '*.manifest' -File)) {
    throw 'version assembly manifest missing from package stage'
  }
  if ((Get-FreeGiB) -lt 10) { throw "only $(Get-FreeGiB) GiB free before packaging" }
  $zip = Join-Path $WorkDir 'brave-windows-component.zip'
  if (Test-Path $zip) { Remove-Item $zip -Force }
  # bsdtar ships with Windows and zips gigabytes far faster than
  # Compress-Archive; fall back if absent.
  if (Get-Command tar.exe -ErrorAction SilentlyContinue) {
    tar.exe -a -cf $zip -C $stage .
    if ($LASTEXITCODE -ne 0) { throw "tar zip failed: $LASTEXITCODE" }
  } else {
    Compress-Archive -Path "$stage\*" -DestinationPath $zip -Force
  }
  if (Get-Command tar.exe -ErrorAction SilentlyContinue) {
    $entries = @(tar.exe -tf $zip)
    if ($LASTEXITCODE -ne 0) { throw "zip listing failed: $LASTEXITCODE" }
    if (-not ($entries -match 'brave\.exe$')) { throw 'brave.exe not inside zip' }
    Write-Log "zip verified: $($entries.Count) entries"
  }
  $item = Get-Item $zip
  if ($item.Length -lt 50MB) { throw "zip suspiciously small: $($item.Length) bytes" }
  $hash = (Get-FileHash $zip -Algorithm SHA256).Hash
  Set-Content -Path "$zip.sha256.txt" -Value "$hash  $($item.Name)"
  Write-Log ("packaged {0}: {1} MiB, SHA256 {2}" -f `
    $item.Name, [math]::Round($item.Length / 1MB, 1), $hash)
}

# ----------------------------------------------------------------- main
$script:Mutex = New-Object Threading.Mutex($false, 'Global\RebBraveBuild')
if (-not $script:Mutex.WaitOne(0)) {
  Write-Host 'another azure_bootstrap instance is already running; exiting'
  exit 2
}
try {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($identity)
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run elevated (Administrator / SYSTEM scheduled task)'
  }
  if ($FromPhase) { Clear-StateFrom $FromPhase }
  # Python path is needed by clone/sync even when tools phase is skipped.
  $script:Python = 'C:\Python312\python.exe'
  Add-MachinePath 'C:\Program Files\Git\cmd'
  Add-MachinePath 'C:\Python312'
  $nodeDir = Get-ChildItem 'C:\reb-tools' -Directory -Filter 'node-v24*-win-x64' `
    -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($nodeDir) { Add-MachinePath $nodeDir.FullName }

  # Windows Developer Mode: brave-core devPreinstall refuses to run
  # without it (Azure VM, 2026-12-27), and Chromium checkout needs
  # unprivileged symlink creation. Set on EVERY run, before the phase
  # loop, because a rerun after a failed init skips the tools phase.
  $unlock = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
  if (-not (Test-Path $unlock)) { New-Item -Path $unlock -Force | Out-Null }
  Set-ItemProperty $unlock -Name AllowDevelopmentWithoutDevLicense -Value 1 -Type DWord
  Set-ItemProperty $unlock -Name AllowAllTrustedApps -Value 1 -Type DWord
  Write-Log 'Windows Developer Mode enabled (AppModelUnlock)'

  Write-Log "azure_bootstrap start: branch $Branch, root $Root, work $WorkDir"
  Write-Log 'reminder: set Azure auto-shutdown in the portal (Operations -> Auto-shutdown)'
  Write-Status 'RUNNING' 'starting'

  $actions = @{
    tools   = { Install-Tools }
    clone   = { Invoke-Clone }
    init    = { Invoke-BraveInit }
    sync    = { Invoke-Sync }
    prepare = { Invoke-Prepare }
    build   = { Invoke-Build }
    package = { Invoke-Package }
  }
  foreach ($phase in $script:Phases) {
    $script:CurrentPhase = $phase
    if (Test-PhaseDone $phase) {
      if ($phase -eq 'tools' -and -not (Test-SdkVersion '10.0.28000.0') -and
          (Get-InstalledSdkVersions).Count -eq 0) {
        Write-Log 'phase tools marked done but no usable Windows SDK; redoing tools'
      } else {
        Write-Log "phase $phase already done; skipping (use -FromPhase $phase to redo)"
        if ($ToPhase -and $phase -eq $ToPhase) { break }
        continue
      }
    }
    Write-Log "=== phase: $phase ==="
    Write-Status 'RUNNING' "phase $phase"
    & $actions[$phase]
    Set-PhaseDone $phase
    if ($ToPhase -and $phase -eq $ToPhase) { break }
  }
  $script:CurrentPhase = 'done'
  if ($ToPhase -and $ToPhase -ne 'package') {
    Write-Status 'DONE' "stopped after phase $ToPhase (-ToPhase); caller continues"
    Write-Log "DONE: stopped after phase $ToPhase (-ToPhase)"
  } else {
    Write-Status 'DONE' 'brave.exe built and packaged; download ZIP, then deallocate/delete VM'
    Write-Log 'DONE: download C:\reb-build\brave-windows-component.zip, then Stop (deallocate) or Delete the VM in the portal'
  }
} catch {
  Write-Status 'FAILED' $_.Exception.Message
  Write-Log "FAILED in phase ${script:CurrentPhase}: $($_.Exception.Message)"
  Write-Log 'rerun the same one-liner to resume; completed phases are skipped'
  exit 1
}
