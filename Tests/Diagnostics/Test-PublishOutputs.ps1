# Checks expected files only; does not build or start services.
param([string]$RepositoryRoot=(Join-Path $PSScriptRoot '../..'))
$ErrorActionPreference='Stop'
$collector='Siztek.Infrastructure.CollectorV1/Release_V1.1'
$central='Siztek.Infrastructure.CentralV1/Release_V1.1'
$checks=@(
 @($collector+'/Collector','Infrastructure.CollectorV1'),
 @($collector+'/Configurator','Collector.Configurator'),
 @($central+'/Central','Central.DB.Insert.Service'),
 @($central+'/Alert','Siztek.Infrastructure.AlertV1'),
 @($central+'/Dashboard','Siztek.Infrastructure.Dashboard')
)
$missing=@()
foreach ($check in $checks) {
 $dir=Join-Path $RepositoryRoot $check[0]; $name=$check[1]
 foreach ($file in @("$name.exe","$name.dll","$name.deps.json","$name.runtimeconfig.json",'coreclr.dll','hostfxr.dll','hostpolicy.dll')) {
  $path=Join-Path $dir $file
  if (!(Test-Path -LiteralPath $path -PathType Leaf)) {$missing += $path}
 }
}
if ($missing.Count) { $missing | Write-Host; throw 'Publish files missing.' }
Write-Host 'PASS: expected self-contained publish files present.'
