# Package existing Visual Studio publish outputs. No build or publish.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = $PSScriptRoot
$iss = Join-Path $root 'SiztekCollectorServer.iss'
$out = Join-Path $root 'InstallerOutput'
$setup = Join-Path $out 'SiztekCollectorServerV1Setup.exe'
if (-not (Test-Path -LiteralPath $iss -PathType Leaf)) { throw "Missing: $iss" }
foreach ($project in @(
    @{ Folder = 'Collector'; Name = 'Infrastructure.CollectorV1' },
    @{ Folder = 'Configurator'; Name = 'Collector.Configurator' }
)) {
    $folder = Join-Path (Join-Path $root 'Release_V1.1') $project.Folder
    foreach ($file in @("$($project.Name).exe", "$($project.Name).dll", "$($project.Name).deps.json", "$($project.Name).runtimeconfig.json", 'coreclr.dll', 'hostfxr.dll', 'hostpolicy.dll', 'System.Private.CoreLib.dll')) {
        $path = Join-Path $folder $file
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing publish file: $path. Publish from Visual Studio first." }
    }
}
# Locate Inno Setup 7/6, including per-user installations.
$isccCandidates = @()
if ($env:LOCALAPPDATA) {
    $isccCandidates += (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 7\ISCC.exe')
    $isccCandidates += (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
}
foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
    if ($base) {
        $isccCandidates += (Join-Path $base 'Inno Setup 7\ISCC.exe')
        $isccCandidates += (Join-Path $base 'Inno Setup 6\ISCC.exe')
    }
}
$isccCommand = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($isccCommand) { $isccCandidates += $isccCommand.Source }
$iscc = $isccCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $iscc) {
    throw 'Inno Setup 7/6 ISCC.exe bulunamadi. Inno Setup kurulumunu kontrol edin.'
}
Write-Host "Inno Setup compiler: $iscc" -ForegroundColor Cyan

# Compile into a fresh temporary output directory; keep the previous setup on failure.
$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('CollectorInstaller_' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    & $iscc "/O$temp" $iss
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed: $LASTEXITCODE" }
    $newSetup = Join-Path $temp 'SiztekCollectorServerV1Setup.exe'
    if (-not (Test-Path -LiteralPath $newSetup -PathType Leaf)) { throw 'Setup EXE missing.' }
    New-Item -ItemType Directory -Path $out -Force | Out-Null
    Copy-Item -LiteralPath $newSetup -Destination $setup -Force
    Write-Host "Setup EXE: $setup" -ForegroundColor Green
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
