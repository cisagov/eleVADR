<#
.SYNOPSIS
  Safe cleanup of eleVADR development leftovers. DRY RUN by default.

.DESCRIPTION
  Lists what it would remove. Nothing is deleted unless you pass -Apply.
  Run from the repo root:   .\cleanup_workspace.ps1            (preview)
                            .\cleanup_workspace.ps1 -Apply     (delete)

  Removes ONLY these categories (all are regenerable or one-off):
    1. Python/tool caches: __pycache__, .pytest_cache, .ruff_cache
    2. Drop-in leftovers in the repo ROOT: APPLY_*.ps1, REVERT_*.ps1, eleVADR_dropin*.zip, eleVADR_revert*.zip
    3. Record-mode output: backend\regression\fixtures\2*_observed.json
    4. Stale Zeek scratch folders in %TEMP%: elevadr-zeek-analysis-* older than 2 hours (-SkipTemp to skip)

  NEVER touched: .git, node_modules, .venv/venv, storage\, backups, .env / .elevadr-platform.env,
  MongoDB data, and any file git tracks (checked with git ls-files when git is available).
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$SkipTemp
)

$ErrorActionPreference = 'Stop'
$root = (Get-Location).Path
if (-not (Test-Path (Join-Path $root 'run_regression_tests.bat'))) {
    Write-Error "Run this from the eleVADR repo root (run_regression_tests.bat not found in $root)."
    exit 2
}

$protectedNames = @('.git', 'node_modules', '.venv', 'venv', 'storage')
function Test-Protected([string]$path) {
    $rel = $path.Substring($root.Length).TrimStart('\', '/')
    foreach ($part in ($rel -split '[\\/]')) {
        if ($protectedNames -contains $part) { return $true }
    }
    $leaf = Split-Path $path -Leaf
    if ($leaf -like '*.env' -or $leaf -eq '.env') { return $true }
    return $false
}

# Files git tracks are never removed.
$tracked = @{}
$gitOk = $false
try {
    $null = & git --version 2>$null
    if ($LASTEXITCODE -eq 0) {
        foreach ($line in (& git ls-files)) { $tracked[($line -replace '/', '\')] = $true }
        $gitOk = $true
    }
} catch { $gitOk = $false }
if (-not $gitOk) {
    Write-Warning "git not available: cannot check which files are tracked. Only the explicit patterns below are used."
}
function Test-Tracked([string]$path) {
    if (-not $gitOk) { return $false }
    $rel = $path.Substring($root.Length).TrimStart('\', '/')
    if ($tracked.ContainsKey($rel)) { return $true }
    # a directory is tracked if any tracked file lives under it
    $prefix = $rel + '\'
    foreach ($k in $tracked.Keys) { if ($k.StartsWith($prefix)) { return $true } }
    return $false
}

$items = New-Object System.Collections.Generic.List[object]
function Add-Item([string]$path, [string]$category) {
    if (Test-Protected $path) { return }
    if (Test-Tracked $path) { return }
    $isDir = (Get-Item -LiteralPath $path -Force).PSIsContainer
    if ($isDir) {
        $size = (Get-ChildItem -LiteralPath $path -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
    } else {
        $size = (Get-Item -LiteralPath $path -Force).Length
    }
    $items.Add([pscustomobject]@{ Path = $path; Category = $category; Bytes = [int64]($size) })
}

# 1. caches (skip descending into protected folders)
$stack = New-Object System.Collections.Generic.Stack[string]
$stack.Push($root)
while ($stack.Count -gt 0) {
    $dir = $stack.Pop()
    foreach ($child in (Get-ChildItem -LiteralPath $dir -Directory -Force -ErrorAction SilentlyContinue)) {
        if ($protectedNames -contains $child.Name) { continue }
        if ($child.Name -in @('__pycache__', '.pytest_cache', '.ruff_cache')) {
            Add-Item $child.FullName 'cache'
        } else {
            $stack.Push($child.FullName)
        }
    }
}

# 2. drop-in leftovers (repo root only, not recursive)
foreach ($pattern in @('APPLY_*.ps1', 'REVERT_*.ps1', 'eleVADR_dropin*.zip', 'eleVADR_revert*.zip')) {
    foreach ($f in (Get-ChildItem -LiteralPath $root -Filter $pattern -File -Force -ErrorAction SilentlyContinue)) {
        Add-Item $f.FullName 'drop-in leftover'
    }
}

# 3. record-mode output
$fixtures = Join-Path $root 'backend\regression\fixtures'
if (Test-Path $fixtures) {
    foreach ($f in (Get-ChildItem -LiteralPath $fixtures -Filter '2*_observed.json' -File -Force -ErrorAction SilentlyContinue)) {
        Add-Item $f.FullName 'record-mode output'
    }
}

# 4. stale Zeek scratch folders in %TEMP%
if (-not $SkipTemp) {
    $cutoff = (Get-Date).AddHours(-2)
    foreach ($d in (Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'elevadr-zeek-analysis-*' -Force -ErrorAction SilentlyContinue)) {
        if ($d.LastWriteTime -lt $cutoff) {
            $size = (Get-ChildItem -LiteralPath $d.FullName -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
            $items.Add([pscustomobject]@{ Path = $d.FullName; Category = 'stale temp'; Bytes = [int64]($size) })
        }
    }
}

if ($items.Count -eq 0) {
    Write-Host 'Nothing to clean.'
    exit 0
}

$items | Sort-Object Category, Path | ForEach-Object {
    '{0,-18} {1,10:N1} KB  {2}' -f $_.Category, ($_.Bytes / 1KB), $_.Path
}
$total = ($items | Measure-Object Bytes -Sum).Sum
Write-Host ''
Write-Host ('{0} item(s), {1:N1} MB total.' -f $items.Count, ($total / 1MB))

if (-not $Apply) {
    Write-Host 'DRY RUN: nothing was deleted. Re-run with -Apply to delete the items above.'
    exit 0
}

$failed = 0
foreach ($item in $items) {
    try {
        Remove-Item -LiteralPath $item.Path -Recurse -Force -ErrorAction Stop
    } catch {
        $failed++
        Write-Warning "Could not remove $($item.Path): $($_.Exception.Message)"
    }
}
Write-Host ('Removed {0} item(s); {1} failed.' -f ($items.Count - $failed), $failed)
if ($failed -gt 0) { exit 1 }
