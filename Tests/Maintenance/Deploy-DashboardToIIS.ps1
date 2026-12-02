# Optional deployment. Uses existing Visual Studio publish output; does not publish.
# Run elevated on IIS host only; preview is default. Backup contains sensitive config.
[CmdletBinding(SupportsShouldProcess=$true)]
param([Parameter(Mandatory=$true)][string]$PublishedRoot,
      [Parameter(Mandatory=$true)][string]$IisPath,
      [Parameter(Mandatory=$true)][string]$AppPool,
      [Parameter(Mandatory=$true)][string]$BackupRoot,
      [switch]$Apply)
$ErrorActionPreference='Stop'
$src=(Resolve-Path -LiteralPath $PublishedRoot).Path.TrimEnd('\')
$dst=(Resolve-Path -LiteralPath $IisPath).Path.TrimEnd('\')
$backupBase=[IO.Path]::GetFullPath($BackupRoot).TrimEnd('\')
function Overlap($a,$b) { $a -eq $b -or $a.StartsWith($b+'\',[StringComparison]::OrdinalIgnoreCase) -or $b.StartsWith($a+'\',[StringComparison]::OrdinalIgnoreCase) }
if ((Overlap $src $dst) -or (Overlap $backupBase $dst) -or (Overlap $backupBase $src)) { throw 'Source, destination and backup must be separate.' }
$hash=(Get-FileHash (Join-Path $src 'wwwroot/app.js')).Hash
if (!(Test-Path (Join-Path $src 'Siztek.Infrastructure.Dashboard.exe') -PathType Leaf)) { throw 'Missing Dashboard EXE' }
Write-Host "Source: $src`nDestination: $dst`nApp pool: $AppPool`nBackup: $backupBase"
if (!$Apply) { Write-Host 'PREVIEW ONLY. No changes.'; return }
if (!$PSCmdlet.ShouldProcess($dst,'Backup and deploy Dashboard to IIS')) { return }
Import-Module WebAdministration
$state=(Get-WebAppPoolState -Name $AppPool).Value
if ($state -notin @('Started','Stopped')) { throw "Unexpected pool state: $state" }
$backup=Join-Path $backupBase ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $backup -Force | Out-Null
if ($state -eq 'Started') { Stop-WebAppPool -Name $AppPool }
try {
  Get-ChildItem -LiteralPath $dst -Force | Copy-Item -Destination $backup -Recurse -Force
  Get-ChildItem -LiteralPath $src -Force | Where-Object { $_.Name -notlike 'appsettings*.json' -and $_.Name -ne 'web.config' } | Copy-Item -Destination $dst -Recurse -Force
  if ((Get-FileHash (Join-Path $dst 'wwwroot/app.js')).Hash -ne $hash) { throw 'Deployed hash mismatch' }
} catch { throw "Deployment failed; inspect destination and restore backup manually: $backup. Pool left stopped. $($_.Exception.Message)" }
if ($state -eq 'Started') { Start-WebAppPool -Name $AppPool }
Write-Host "Deployment copied and app.js verified. Backup: $backup. Run API smoke test next."
