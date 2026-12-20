; Inno Setup Script for IlPanda Browser (Windows 11 / 10)
#define MyAppName "IlPanda"
#define MyAppVersion "1.1.3"
#define MyAppPublisher "d4ruerk"
#define MyAppURL "https://github.com/d4ruerk/IlPanda"
#define MyAppExeName "ilpanda.exe"

[Setup]
AppId={{8B309D5B-4C9D-4283-93EB-3C6698188172}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=IlPanda-Setup-{#MyAppVersion}
SetupIconFile=..\assets\icons\ilpanda.ico
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
PrivilegesRequired=lowest

[Languages]
Name: "italian"; MessagesFile: "compiler:Languages\Italian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\ilpanda.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\ilpanda-vaultd.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\ilpanda-mcp.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\icons\ilpanda.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\ilpanda.ico"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\ilpanda.ico"; Tasks: desktopicon

[Registry]
; Register IlPanda as potential default browser & protocol handler for panda://
Root: HKCU; Subkey: "Software\Classes\panda"; ValueType: string; ValueName: ""; ValueData: "URL:IlPanda Protocol"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\panda"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\panda\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyAppExeName},0"
Root: HKCU; Subkey: "Software\Classes\panda\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
