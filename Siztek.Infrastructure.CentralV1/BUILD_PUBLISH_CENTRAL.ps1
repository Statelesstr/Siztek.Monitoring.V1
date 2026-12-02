# Siztek Central V1.1 - Central Service + IIS Dashboard
# Run from the root of Siztek.Infrastructure.CentralV1.
# Outputs: <source>\Release_V1.1\Central and <source>\Release_V1.1\Dashboard
# Does not install/restart services, touch IIS, SQL or runtime configuration.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$source = $PSScriptRoot
$release = Join-Path $source 'Release_V1.1'
$solution = Join-Path $source 'Siztek.Infrastructure.Monitoring.slnx'
$projects = @(
    @{ Name = 'Central'; Project = 'Central.DB.Insert.Service\Central.DB.Insert.Service.csproj'; Exe = 'Central.DB.Insert.Service.exe' },
    @{ Name = 'Dashboard'; Project = 'Siztek.Infrastructure.Dashboard\Siztek.Infrastructure.Dashboard.csproj'; Exe = 'Siztek.Infrastructure.Dashboard.exe' }
)

function Invoke-Dotnet {
    param([string[]]$Arguments)
    & dotnet @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet failed (exit $LASTEXITCODE): $($Arguments -join ' ')"
    }
}

function Verify-Publish {
    param([string]$Folder, [string]$Exe)
    foreach ($item in @($Exe, 'coreclr.dll', 'hostfxr.dll', 'hostpolicy.dll', 'System.Private.CoreLib.dll')) {
        $path = Join-Path $Folder $item
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Publish verification failed. Missing: $path"
        }
    }
}

function Install-PublishFolders {
    param([string]$Staging, [string]$Destination, [string[]]$Names)

    $backup = Join-Path $Staging '__previous_release_backup'
    New-Item -ItemType Directory -Path $backup -Force | Out-Null
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null

    # Back up both previous outputs before replacing either one.
    foreach ($name in $Names) {
        $target = Join-Path $Destination $name
        if (Test-Path -LiteralPath $target) {
            Copy-Item -LiteralPath $target -Destination (Join-Path $backup $name) -Recurse -Force
        }
    }

    $changed = New-Object 'System.Collections.Generic.List[string]'
    try {
        foreach ($name in $Names) {
            $target = Join-Path $Destination $name
            if (Test-Path -LiteralPath $target) {
                Remove-Item -LiteralPath $target -Recurse -Force
            }
            $changed.Add($name)
            Copy-Item -LiteralPath (Join-Path $Staging $name) -Destination $target -Recurse -Force
        }
    }
    catch {
        Write-Warning 'Release copy failed. Attempting to restore previous publish folders.'
        foreach ($name in $changed) {
            $target = Join-Path $Destination $name
            $previous = Join-Path $backup $name
            if (Test-Path -LiteralPath $target) {
                Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath $previous) {
                Copy-Item -LiteralPath $previous -Destination $target -Recurse -Force
            }
        }
        throw
    }
}

if (-not (Test-Path -LiteralPath $solution -PathType Leaf)) {
    throw "Run this script from the Central source root. Missing: $solution"
}
foreach ($item in $projects) {
    $projectPath = Join-Path $source $item.Project
    if (-not (Test-Path -LiteralPath $projectPath -PathType Leaf)) {
        throw "Missing project: $projectPath"
    }
}
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw '.NET SDK is not installed or dotnet is not on PATH.'
}
$sdkList = & dotnet --list-sdks
if ($LASTEXITCODE -ne 0 -or -not ($sdkList -match '^10\.')) {
    throw '.NET 10 SDK is required.'
}

$staging = Join-Path ([System.IO.Path]::GetTempPath()) ('SiztekCentralPublish_' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $staging -Force | Out-Null

Push-Location $source
try {
    Write-Host "SOURCE:  $source" -ForegroundColor Cyan
    Write-Host "RELEASE: $release" -ForegroundColor Cyan

    Invoke-Dotnet -Arguments @('restore', $solution)
    Invoke-Dotnet -Arguments @('build', $solution, '-c', 'Release', '--no-restore')

    foreach ($item in $projects) {
        $projectPath = Join-Path $source $item.Project
        $output = Join-Path $staging $item.Name
        Invoke-Dotnet -Arguments @('publish', $projectPath, '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true', '-p:PublishSingleFile=false', '-o', $output)
        Verify-Publish -Folder $output -Exe $item.Exe
    }

    $dash = Join-Path $staging 'Dashboard'
    foreach ($relative in @('web.config', 'wwwroot\index.html')) {
        if (-not (Test-Path -LiteralPath (Join-Path $dash $relative) -PathType Leaf)) {
            throw "Dashboard publish is missing: $relative"
        }
    }

    Install-PublishFolders -Staging $staging -Destination $release -Names @('Central', 'Dashboard')
    Verify-Publish -Folder (Join-Path $release 'Central') -Exe 'Central.DB.Insert.Service.exe'
    Verify-Publish -Folder (Join-Path $release 'Dashboard') -Exe 'Siztek.Infrastructure.Dashboard.exe'

    Write-Host 'SUCCESS: Central + Dashboard published.' -ForegroundColor Green
    Write-Host "Central:   $(Join-Path $release 'Central')"
    Write-Host "Dashboard: $(Join-Path $release 'Dashboard')"
    Write-Host 'Services, IIS, SQL and runtime settings were not changed.'
}
finally {
    Pop-Location
    if (Test-Path -LiteralPath $staging) {
        Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
    }
}
