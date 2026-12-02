#define AppName "Siztek Infrastructure Collector"
[Setup]
AppId={{D7A0D0CB-7E55-4C46-AD94-1E85705C97A2}
AppName={#AppName}
AppVersion=1.0.0
DefaultDirName={autopf}\Siztek\CollectorConfigurator
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
OutputDir=InstallerOutput
OutputBaseFilename=SiztekCollectorServerV1Setup
Compression=lzma2
SolidCompression=yes
UninstallDisplayName={#AppName}

[Files]
Source: "Release_V1.1\Configurator\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "Release_V1.1\Collector\*"; DestDir: "{app}\WorkerPayload"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\Siztek Collector Configurator"; Filename: "{app}\Collector.Configurator.exe"
Name: "{commondesktop}\Siztek Collector Configurator"; Filename: "{app}\Collector.Configurator.exe"

[Run]
Filename: "{app}\Collector.Configurator.exe"; Description: "Kurulum tamamlandığında Configurator'ı başlat"; Flags: postinstall nowait skipifsilent runascurrentuser

[UninstallRun]
; Stop and delete the Windows Service before removing installed application files.
; PowerShell waits for stop; sc.exe delete removes the SCM registration.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""$s=Get-Service -Name 'SiztekInfrastructureCollector' -ErrorAction SilentlyContinue; if($s) {{ if($s.Status -ne 'Stopped') {{ Stop-Service -Name $s.Name -Force -ErrorAction Stop; $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(45)) }}; & sc.exe delete $s.Name | Out-Null; if($LASTEXITCODE -ne 0) {{ exit 1 }} }}"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveCollectorService"

[UninstallDelete]
; Worker is installed outside {app}, in its own dedicated directory.
Type: filesandordirs; Name: "{autopf}\Siztek\InfrastructureCollector"

[Code]
function IsSupportedServer: Boolean;
var Version: TWindowsVersion;
begin
  GetWindowsVersionEx(Version);
  Result := (Version.Major = 10) and (Version.ProductType <> VER_NT_WORKSTATION) and
    ((Version.Build >= 17763) and (Version.Build < 30000));
end;
function InitializeSetup: Boolean;
begin
  Result := IsSupportedServer;
  if not Result then
    MsgBox('Yalnızca Windows Server 2019/2022/2025 x64 desteklenir. Desktop Experience gereklidir.', mbError, MB_OK);
end;
