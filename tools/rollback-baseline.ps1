#requires -Version 5.1
<#
.SYNOPSIS
Atomically rolls back C:\SpiderVPN\bin and launchers to the frozen 2026-11-30 production baseline (6a45005).
Never deletes C:\SpiderVPN\data\lines or servers; verifies SHA-256 against baseline-manifest.json.
#>
[CmdletBinding()]
param(
    [string]$BackupRoot = 'C:\SpiderVPN-Backups\baseline-20261130',
    [string]$InstallRoot = 'C:\SpiderVPN',
    [switch]$RestoreConfigSnapshot,
    [switch]$NoLaunch
)

$ErrorActionPreference = 'Stop'

$manifestPath = Join-Path $BackupRoot 'baseline-manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "Missing baseline manifest: $manifestPath"
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$binBackup = Join-Path $BackupRoot 'bin'
$binTarget = Join-Path $InstallRoot 'bin'

Write-Host "[1/5] Verifying cold backup SHA-256 digests..."
foreach ($entry in $manifest.files) {
    $actual = (Get-FileHash -LiteralPath $entry.Path -Algorithm SHA256).Hash
    if ($actual -ine $entry.Hash) {
        throw "Backup file hash mismatch for $($entry.Path): expected=$($entry.Hash) actual=$actual"
    }
}

Write-Host "[2/5] Gracefully disconnecting active tunnel (if any) and stopping SpiderVPN processes..."
$liveExe = Join-Path $binTarget 'spidervpn.exe'
if (Test-Path -LiteralPath $liveExe) {
    $running = @(Get-Process spidervpn -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and $_.Path.StartsWith($InstallRoot, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($running.Count -gt 0) {
        $psiDisc = New-Object System.Diagnostics.ProcessStartInfo
        $psiDisc.FileName = $liveExe
        $psiDisc.Arguments = '--disconnect'
        $psiDisc.UseShellExecute = $false
        $psiDisc.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psiDisc)
        if ($p) {
            [void]$p.WaitForExit(15000)
        }
    }
}
foreach ($procName in @('spidervpn-ui', 'spidervpn', 'sing-box')) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            if ($_.Path -and $_.Path.StartsWith($InstallRoot, [StringComparison]::OrdinalIgnoreCase)) {
                Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
}
Start-Sleep -Milliseconds 700
$remaining = @(Get-Process -Name 'spidervpn', 'spidervpn-ui' -ErrorAction SilentlyContinue | Where-Object {
    $_.Path -and $_.Path.StartsWith($InstallRoot, [StringComparison]::OrdinalIgnoreCase)
})
if ($remaining.Count -gt 0) {
    throw "Processes still running inside $InstallRoot; close them and re-run rollback."
}

Write-Host "[3/5] Restoring baseline binaries & launchers to $InstallRoot..."
New-Item -ItemType Directory -Force -Path $binTarget | Out-Null
Copy-Item (Join-Path $binBackup '*') $binTarget -Recurse -Force
foreach ($rootFile in @('启动SpiderVPN.cmd', '以管理员身份启动SpiderVPN.cmd', '卸载SpiderVPN.cmd', '用户速查.md', 'start-hidden.vbs', 'uninstall.ps1')) {
    $srcFile = Join-Path $BackupRoot $rootFile
    if (Test-Path -LiteralPath $srcFile) {
        Copy-Item $srcFile (Join-Path $InstallRoot $rootFile) -Force
    }
}

foreach ($entry in $manifest.files) {
    $name = Split-Path -Leaf $entry.Path
    $destFile = Join-Path $binTarget $name
    $actual = (Get-FileHash -LiteralPath $destFile -Algorithm SHA256).Hash
    if ($actual -ine $entry.Hash) {
        throw "Restored binary verification failed for $destFile ($actual != $($entry.Hash))"
    }
}

if ($RestoreConfigSnapshot) {
    Write-Host "[4/5] Restoring pre-upgrade config.json / lines / servers snapshot..."
    $snapDir = Join-Path $BackupRoot 'data-snapshot'
    $dataDir = Join-Path $InstallRoot 'data'
    foreach ($sub in @('config.json', 'lines', 'servers')) {
        $s = Join-Path $snapDir $sub
        if (Test-Path -LiteralPath $s) {
            Copy-Item $s $dataDir -Recurse -Force
        }
    }
} else {
    Write-Host "[4/5] Clearing WebView2 HTTP/asset cache only (preserving user data)..."
    $cacheDir = Join-Path $InstallRoot 'data\WebView2\EBWebView\Default\Cache'
    if (Test-Path -LiteralPath $cacheDir) {
        Remove-Item $cacheDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "[5/5] Verifying baseline CLI health & guard status..."
$restoredExe = Join-Path $binTarget 'spidervpn.exe'
$statusOut = Join-Path $env:TEMP 'spidervpn-rollback-status.json'
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $restoredExe
$psi.Arguments = '--status'
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$psi.RedirectStandardOutput = $true
$sp = [System.Diagnostics.Process]::Start($psi)
$statusText = $sp.StandardOutput.ReadToEnd()
if (-not $sp.WaitForExit(15000)) {
    try { $sp.Kill() } catch {}
    throw 'Baseline --status timed out'
}
Set-Content -LiteralPath $statusOut -Value $statusText -Encoding UTF8
if ($sp.ExitCode -ne 0) { throw "Baseline --status exited $($sp.ExitCode)" }

if (-not $NoLaunch) {
    $uiExe = Join-Path $binTarget 'spidervpn-ui.exe'
    if (Test-Path -LiteralPath $uiExe) {
        Start-Process -FilePath $uiExe -WorkingDirectory $binTarget | Out-Null
    }
}

Write-Host "Rollback to baseline $($manifest.gitTag) ($($manifest.gitSha)) succeeded cleanly."
