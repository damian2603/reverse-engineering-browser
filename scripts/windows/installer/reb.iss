; Reverse Engineering Browser - per-user Inno Setup installer.
; Payload is the verified package layout (brave\, bin\, launcher\,
; MANIFEST.json) produced by package_zip.py, extracted to PayloadDir.
; Build: ISCC.exe /DPayloadDir=<dir> /DAppVersion=<version> reb.iss
; Unsigned until the signing decision lands
; (docs/development/windows-signing-decision.md); SmartScreen will warn.

#ifndef PayloadDir
  #error PayloadDir must point at the extracted package directory
#endif
#ifndef AppVersion
  #define AppVersion "0.0.0-preview"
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
function InitializeSetup(): Boolean;
begin
  Result := True;
  if not FileExists(ExpandConstant('{#PayloadDir}\MANIFEST.json')) then
  begin
    MsgBox('Payload has no MANIFEST.json; refusing to build an installer from an unverified package.', mbError, MB_OK);
    Result := False;
  end;
end;
