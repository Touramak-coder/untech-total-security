; Installateur Windows d'UNTECH Total Security (Inno Setup 6.3 ou plus récent)
; Installe l'application, le service Windows « UntechTotalSecurity » (démarrage automatique, SYSTEM)
; et l'icône de notification lancée à l'ouverture de chaque session.
#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif
#define AppExe "UntechTotalSecurity.exe"
#define ServiceName "UntechTotalSecurity"

[Setup]
AppId={{9B6E1C42-3A5D-4F8E-B1C7-2D4A6E8F0C13}
AppName=UNTECH Total Security
AppVersion={#AppVersion}
AppVerName=UNTECH Total Security {#AppVersion}
AppPublisher=UNTECH - Univers Des Nouvelles Technologies
VersionInfoVersion={#AppVersion}.0
VersionInfoDescription=Installation d'UNTECH Total Security
DefaultDirName={autopf}\UNTECH Total Security
DefaultGroupName=UNTECH Total Security
OutputDir=..\dist
OutputBaseFilename=UNTECH-Total-Security-{#AppVersion}-installation
SetupIconFile=..\assets\untech.ico
WizardImageFile=wizard.bmp
WizardSmallImageFile=wizard-small.bmp
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName=UNTECH Total Security
Compression=lzma2/max
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
CloseApplications=yes
#ifdef SIGN
; signature de l'installateur et du programme de désinstallation (ISCC /DSIGN /Suntech=...)
SignTool=untech
SignedUninstaller=yes
#endif

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\build\untech_app.dist\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{group}\UNTECH Total Security"; Filename: "{app}\{#AppExe}"
Name: "{group}\Désinstaller UNTECH Total Security"; Filename: "{uninstallexe}"
Name: "{autodesktop}\UNTECH Total Security"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; icône de notification au démarrage de chaque session (tous les comptes)
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "UNTECH Total Security"; ValueData: """{app}\{#AppExe}"" --tray"; Flags: uninsdeletevalue

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,UNTECH Total Security}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\sc.exe"; Parameters: "stop {#ServiceName}"; Flags: runhidden; RunOnceId: "ArretService"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#AppExe}"; Flags: runhidden; RunOnceId: "ArretInterface"
Filename: "{sys}\sc.exe"; Parameters: "delete {#ServiceName}"; Flags: runhidden; RunOnceId: "SuppressionService"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\UNTECH Total Security"

[Code]
function Sc(const Params: String): Integer;
var
  RC: Integer;
begin
  if not Exec(ExpandConstant('{sys}\sc.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, RC) then
    RC := -1;
  Result := RC;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  RC: Integer;
begin
  { mise à jour : le service et l'interface doivent être arrêtés pour remplacer les fichiers }
  Sc('stop {#ServiceName}');
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, RC);
  Sleep(2000);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Bin: String;
begin
  if CurStep = ssPostInstall then
  begin
    Bin := '"\"' + ExpandConstant('{app}\{#AppExe}') + '\" --service"';
    if Sc('query {#ServiceName}') = 1060 then
      Sc('create {#ServiceName} binPath= ' + Bin + ' start= auto DisplayName= "UNTECH Total Security"')
    else
      Sc('config {#ServiceName} binPath= ' + Bin + ' start= auto');
    Sc('description {#ServiceName} "Protection en temps reel, analyses programmees et mises a jour d''UNTECH Total Security."');
    Sc('failure {#ServiceName} reset= 86400 actions= restart/5000/restart/10000/restart/60000');
    Sc('start {#ServiceName}');
  end;
end;
