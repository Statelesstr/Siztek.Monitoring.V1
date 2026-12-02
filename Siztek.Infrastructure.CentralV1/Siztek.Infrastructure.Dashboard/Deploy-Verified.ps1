param(
 [string]$Project="C:\Users\elzer.hara\Documents\GitHub\Siztek.Infrastructure.Monitoring\Siztek.Infrastructure.Dashboard\Siztek.Infrastructure.Dashboard.csproj",
 [string]$IisPath="C:\inetpub\SiztekMonitoringDashboard",
 [string]$AppPool="SiztekMonitoringDashboard"
)
$ErrorActionPreference="Stop"
$stage="C:\Temp\SiztekPublishStage"
$backup="C:\Temp\SiztekIISBackup_$(Get-Date -Format yyyyMMdd_HHmmss)"
if(!(Test-Path $Project)){throw "Project not found: $Project"}
New-Item -ItemType Directory -Force -Path $stage | Out-Null
dotnet publish $Project -c Release -o $stage
if($LASTEXITCODE -ne 0){throw "Publish failed; IIS not modified"}
$srcJs=Join-Path (Split-Path $Project) "wwwroot\app.js"
$stageJs=Join-Path $stage "wwwroot\app.js"
if(!(Test-Path $stageJs)){throw "Missing staged app.js"}
$hash1=(Get-FileHash $srcJs -Algorithm SHA256).Hash
$hash2=(Get-FileHash $stageJs -Algorithm SHA256).Hash
if($hash1 -ne $hash2){throw "Staged app.js differs from source; IIS not modified"}
if(!(Test-Path $IisPath)){throw "IIS destination not found"}
New-Item -ItemType Directory -Force -Path $backup | Out-Null
Copy-Item (Join-Path $IisPath '*') $backup -Recurse -Force
Import-Module WebAdministration
Stop-WebAppPool -Name $AppPool
try {
 Get-ChildItem $stage -Force | Where-Object Name -ne 'appsettings.json' | ForEach-Object {
  Copy-Item $_.FullName $IisPath -Recurse -Force
 }
} finally { Start-WebAppPool -Name $AppPool }
$hash3=(Get-FileHash (Join-Path $IisPath "wwwroot\app.js") -Algorithm SHA256).Hash
if($hash1 -ne $hash3){throw "Deployed app.js hash mismatch. Backup: $backup"}
Write-Host "Deployment successful. Backup: $backup"
