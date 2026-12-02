# Read-only comparison of source and published/deployed app.js.
param([string]$ProjectRoot = (Join-Path $PSScriptRoot '../../Siztek.Infrastructure.CentralV1/Siztek.Infrastructure.Dashboard'),
      [string]$PublishedRoot = (Join-Path $PSScriptRoot '../../Siztek.Infrastructure.CentralV1/Release_V1.1/Dashboard'),
      [string]$DeployedRoot)
$ErrorActionPreference='Stop'
$source = (Get-FileHash (Join-Path $ProjectRoot 'wwwroot/app.js') -Algorithm SHA256).Hash
$roots = @($PublishedRoot); if ($DeployedRoot) { $roots += $DeployedRoot }
foreach ($root in $roots) {
    $hash = (Get-FileHash (Join-Path $root 'wwwroot/app.js') -Algorithm SHA256).Hash
    if ($hash -ne $source) { throw "app.js hash mismatch: $root" }
    Write-Host "PASS: $root" -ForegroundColor Green
}
