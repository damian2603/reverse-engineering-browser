; Reverse Engineering Browser - per-user Inno Setup installer.
; Payload is the verified package layout (brave\, bin\, launcher\,
; MANIFEST.json) produced by package_zip.py, extracted to PayloadDir.
; Build: ISCC.exe /DPayloadDir=<dir> /DAppVersion=<version> reb.iss
; Unsigned until the signing decision lands
; (docs/development/windows-signing-decision.md); SmartScreen will warn.
; The WebView2 runtime is not bundled (evergreen default,
; docs/development/windows-webview2-runtime-decision.md): setup warns
; when it is missing or below the host shell's floor, and the shell
; itself refuses by name at session start either way.

#ifndef PayloadDir
  #error PayloadDir must point at the extracted package directory
#endif
#ifndef AppVersion
  #define AppVersion "0.0.0-preview"
#endif
; Compile-time payload check: PayloadDir is a build-machine path, so
; testing it in InitializeSetup would test the user's machine instead
; and refuse every real install.
#define ManifestPath PayloadDir + "\MANIFEST.json"
#if !FileExists(ManifestPath)
  #error Payload has no MANIFEST.json; refusing to build an installer from an unverified package.
#endif

[Setup]
AppId={{7E2A6B41-9C3D-4F58-A1B7-2D4E6F8091A3}
AppName=Reverse Engineering Browser
AppVersion={#AppVersion}
AppPublisher=Reverse Engineering Browser
DefaultDirName={localappdata}\Programs\ReverseEngineeringBrowser
DefaultGroupName=Reverse Engineering Browser
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=Output
OutputBaseFilename=reb-windows-{#AppVersion}-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=Reverse Engineering Browser {#AppVersion}
; Session evidence lives outside the install dir and is never touched
; by install/uninstall.

[Files]
Source: "{#PayloadDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{group}\Origin Trace (live session)"; Filename: "pythonw.exe"; Parameters: """{app}\launcher\run_live_session.py"" --webview-host --help"; WorkingDir: "{app}"; Comment: "Start a capture session (see README-WINDOWS.md for arguments)"
Name: "{group}\README"; Filename: "{app}\README-WINDOWS.md"
Name: "{group}\Uninstall"; Filename: "{uninstallexe}"

[Run]
Filename: "{app}\README-WINDOWS.md"; Description: "Open the Windows README"; Flags: postinstall shellexec skipifsilent unchecked

[Code]
{ Oldest WebView2 runtime the host shell accepts; keep in step with
  kMinimumRuntimeMajor in apps/windows-host/main.cpp. }
const
  WebView2MinimumMajor = 120;
  WebView2ClientKey =
    'Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function RuntimeMajorAt(RootKey: Integer; SubKey: String): Integer;
var
  Version: String;
  Dot: Integer;
begin
  Result := 0;
  { Microsoft's documented detection: the pv value under the EdgeUpdate
    client key, per-machine (HKLM, WOW6432Node on 64-bit Windows) or
    per-user (HKCU); missing, empty or 0.0.0.0 means not installed. }
  if RegQueryStringValue(RootKey, SubKey, 'pv', Version) then
  begin
    Dot := Pos('.', Version);
    if Dot > 1 then
      Result := StrToIntDef(Copy(Version, 1, Dot - 1), 0);
  end;
end;

function WebView2RuntimeMajor(): Integer;
var
  PerUser: Integer;
begin
  Result := RuntimeMajorAt(HKLM, 'SOFTWARE\WOW6432Node\' + WebView2ClientKey);
  PerUser := RuntimeMajorAt(HKCU, 'Software\' + WebView2ClientKey);
  if PerUser > Result then
    Result := PerUser;
end;

function InitializeSetup(): Boolean;
var
  Major: Integer;
begin
  Result := True;
  Major := WebView2RuntimeMajor();
  if (Major < WebView2MinimumMajor) and not WizardSilent then
  begin
    { Warn, do not refuse: capture and the loopback UI in a browser work
      without the runtime; only the --webview-host window needs it, and
      the shell refuses by name if it is still missing then. Setup does
      not download anything: an unsigned per-user installer fetching
      code at install time is a worse trade than this warning (see the
      runtime decision doc). }
    if MsgBox(
        'The Microsoft Edge WebView2 Runtime (version ' +
        IntToStr(WebView2MinimumMajor) + ' or newer) was not found on ' +
        'this PC. It is normally installed with Windows/Edge and ' +
        'updates itself; this installer does not bundle it.' + #13#10 +
        #13#10 +
        'Without it the Origin Trace window (--webview-host) will ' +
        'refuse to open; everything else still works. Install the ' +
        'runtime from ' +
        'https://developer.microsoft.com/microsoft-edge/webview2/consumer/ ' +
        '(the Evergreen Standalone Installer there works offline).' +
        #13#10 + #13#10 + 'Continue installing anyway?',
        mbConfirmation, MB_YESNO) = IDNO then
      Result := False;
  end;
end;
