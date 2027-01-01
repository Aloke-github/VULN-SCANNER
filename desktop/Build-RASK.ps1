[CmdletBinding()]
param([switch]$Preview)
$ErrorActionPreference = 'Stop'
$desktop = $PSScriptRoot
$project = Split-Path $desktop -Parent
$cache = Join-Path $desktop '.cache'
New-Item -ItemType Directory -Force -Path $cache | Out-Null
$env:npm_config_cache = Join-Path $cache 'npm'
$env:ELECTRON_CACHE = Join-Path $cache 'electron'
$env:ELECTRON_BUILDER_CACHE = Join-Path $cache 'builder'
$env:RASK_DATA_DIR = Join-Path $project 'data'
$env:TEMP = Join-Path $cache 'temp'
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
Push-Location $desktop
try {
    Write-Host 'Installing locked desktop dependencies ...' -ForegroundColor Cyan
    npm.cmd ci --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw 'npm dependency installation failed.' }
    if (-not (Test-Path '.\node_modules\electron\dist\electron.exe')) {
        node.exe .\node_modules\electron\install.js
        if ($LASTEXITCODE -ne 0) { throw 'Electron runtime download failed.' }
    }
    npm.cmd test
    if ($LASTEXITCODE -ne 0) { throw 'Automated engine tests failed.' }
    if ($Preview) {
        npm.cmd start
        if ($LASTEXITCODE -ne 0) { throw 'Desktop preview failed.' }
    } else {
        npm.cmd run dist:win
        if ($LASTEXITCODE -ne 0) { throw 'Windows installer build failed.' }
        Write-Host 'Installer created in:' -ForegroundColor Green
        Get-ChildItem (Join-Path $desktop 'release') -Filter 'RASK-Setup-*.exe' | Select-Object FullName
    }
} finally {
    Pop-Location
}
