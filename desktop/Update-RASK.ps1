[CmdletBinding()]
param([switch]$Preview,[switch]$Install)
$ErrorActionPreference = 'Stop'
$desktop = $PSScriptRoot
$project = Split-Path $desktop -Parent
Push-Location $project
try {
    $root = git rev-parse --show-toplevel
    if ($LASTEXITCODE -ne 0) { throw 'RASK must be inside its Git checkout.' }
    if ([IO.Path]::GetFullPath($root) -ne [IO.Path]::GetFullPath($project)) { throw 'Unexpected checkout root.' }
    $branch = git branch --show-current
    if ($LASTEXITCODE -ne 0 -or $branch -ne 'main') { throw 'Switch to the reviewed main branch before updating.' }
    $status = git status --porcelain
    if ($LASTEXITCODE -ne 0 -or $status) { throw 'Working tree is not clean. Review, commit, or otherwise preserve local changes before updating.' }
    $remote = git remote get-url origin
    if ($LASTEXITCODE -ne 0) { throw 'No GitHub origin is configured.' }
    if ($remote -notmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)Aloke-github/(VULN-SCANNER|RASK)(\.git)?$') { throw 'Origin is not the expected RASK GitHub repository. Review it before updating.' }
    Write-Host "Update source: $remote" -ForegroundColor Cyan
    $answer = Read-Host 'Fetch and fast-forward from origin/main? (yes/no)'
    if ($answer -ne 'yes') { return }
    git fetch origin main
    if ($LASTEXITCODE -ne 0) { throw 'Git fetch failed. Check access and TLS settings; do not disable verification.' }
    git merge-base --is-ancestor HEAD FETCH_HEAD
    if ($LASTEXITCODE -ne 0) { throw 'The remote branch is not a fast-forward. Stop and review the histories.' }
    $workspace = Join-Path $project 'data\workspace.json'
    if (Test-Path -LiteralPath $workspace) {
        $backupDir = Join-Path $project 'data\backups'
        New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
        $backup = Join-Path $backupDir ("workspace-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + ".json")
        Copy-Item -LiteralPath $workspace -Destination $backup
        Write-Host 'Workspace backup created.' -ForegroundColor Green
    }
    git merge --ff-only FETCH_HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Fast-forward update failed. No force reset will be attempted.' }
    git log -1 --oneline
    $builder = Join-Path $desktop 'Build-RASK.ps1'
    if ($Preview) { & $builder -Preview }
    else {
        & $builder
        if ($Install) {
            $version = (Get-Content (Join-Path $desktop 'package.json') -Raw | ConvertFrom-Json).version
            $installer = Join-Path $desktop ("release\RASK-Setup-$version-x64.exe")
            if (-not (Test-Path -LiteralPath $installer)) { throw 'Expected new installer was not found.' }
            $answer = Read-Host 'Open the locally built installer? (yes/no)'
            if ($answer -eq 'yes') { Invoke-Item -LiteralPath $installer }
        }
    }
} finally {
    Pop-Location
}
