<#
.SYNOPSIS
    One-click cold-import handoff wrapper for agy-session-transfer on Windows.
.DESCRIPTION
    Lists available encrypted remote sessions (decrypting only the small v2 metadata header),
    optionally closes Antigravity (including tray/background language_server processes),
    runs transfer.py import with full safety guards, and optionally relaunches Antigravity.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\handoff-import.ps1" -Project "my_project" -AutoClose -Relaunch
#>
[CmdletBinding()]
param(
    [string]$Project = "",
    [string]$ConvId = "",
    [string]$File = "",
    [string]$ProjectId = "",
    [string]$Workspace = "",
    [switch]$AutoClose,
    [switch]$Relaunch,
    [switch]$Force,
    [switch]$AllowSelf,
    [switch]$ListOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$TransferPy = Join-Path $PSScriptRoot "transfer.py"
if (-not (Test-Path $TransferPy)) {
    throw "transfer.py not found at $TransferPy"
}

function Get-AntigravityProcesses {
    Get-CimInstance Win32_Process | Where-Object {
        ($_.Name -ieq "Antigravity.exe") -or (
            ($_.Name -ilike "language_server*") -and (
                (-not $_.ExecutablePath) -or
                ($_.ExecutablePath -imatch "antigravity|\.gemini")
            )
        )
    }
}

function Find-AntigravityExe([object[]]$RunningProcs) {
    foreach ($p in $RunningProcs) {
        if ($p.Name -ieq "Antigravity.exe" -and $p.ExecutablePath -and (Test-Path $p.ExecutablePath)) {
            return $p.ExecutablePath
        }
    }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Antigravity\Antigravity.exe"),
        (Join-Path $env:ProgramFiles "Antigravity\Antigravity.exe")
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) {
            return $c
        }
    }
    return $null
}

# 1. Fast header-only preview of remote bundles
$listArgs = @($TransferPy, "list", "--decrypt-meta")
if ($Project) { $listArgs += @("--project", $Project) }
if ($ConvId) { $listArgs += @("--conv-id", $ConvId) }

Write-Host "Scanning remote encrypted session headers..." -ForegroundColor Cyan
$listJson = & python @listArgs
if ($LASTEXITCODE -ne 0) {
    throw "Failed to list remote sessions (exit code $LASTEXITCODE)."
}

$sessions = @()
if ($listJson) {
    $parsed = $listJson | ConvertFrom-Json
    if ($parsed -is [System.Array]) {
        $sessions = $parsed
    } elseif ($null -ne $parsed) {
        $sessions = @($parsed)
    }
}

if ($sessions.Count -eq 0) {
    Write-Host "No matching encrypted session bundles found." -ForegroundColor Yellow
    exit 0
}

$sessions | Select-Object `
    @{ Name = "Device"; Expression = { $_.deviceId } }, `
    @{ Name = "CreatedAt"; Expression = { $_.createdAt } }, `
    @{ Name = "Title"; Expression = { if ($_.PSObject.Properties["title"] -and $_.title) { $_.title } else { "(v1 / no meta)" } } }, `
    @{ Name = "Steps"; Expression = { if ($_.PSObject.Properties["stepCount"] -and $null -ne $_.stepCount) { $_.stepCount } else { "-" } } }, `
    @{ Name = "ConvId"; Expression = { if ($_.PSObject.Properties["conversationId"] -and $_.conversationId) { $_.conversationId.Substring(0, [Math]::Min(8, $_.conversationId.Length)) } else { "-" } } }, `
    @{ Name = "File"; Expression = { $_.filename } } | Format-Table -AutoSize

if ($ListOnly) {
    exit 0
}

# 2. Ensure Antigravity & its language_server are stopped cleanly
$running = @(Get-AntigravityProcesses)
$agyExe = Find-AntigravityExe -RunningProcs $running

if ($running.Count -gt 0) {
    $shouldClose = $AutoClose.IsPresent
    if (-not $shouldClose) {
        Write-Host ("Detected {0} running Antigravity process(es) (note: tray background mode keeps processes alive)." -f $running.Count) -ForegroundColor Yellow
        $answer = Read-Host "Close Antigravity now and continue import? [y/N]"
        $shouldClose = ($answer -match "^[yY]")
    }
    if (-not $shouldClose) {
        Write-Host "Import cancelled. Exit Antigravity completely (including system tray) and retry." -ForegroundColor Yellow
        exit 1
    }

    Write-Host "Stopping Antigravity processes..." -ForegroundColor Cyan
    Get-Process -Name "Antigravity" -ErrorAction SilentlyContinue | ForEach-Object {
        try { [void]$_.CloseMainWindow() } catch {}
    }
    Start-Sleep -Seconds 2

    $remaining = @(Get-AntigravityProcesses)
    foreach ($proc in $remaining) {
        try {
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        } catch {}
    }

    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        $still = @(Get-AntigravityProcesses)
        if ($still.Count -eq 0) { break }
        Start-Sleep -Milliseconds 300
    }
    $stillRunning = @(Get-AntigravityProcesses)
    if ($stillRunning.Count -gt 0) {
        throw "Timed out waiting for Antigravity processes to stop. Please close them manually and retry."
    }
}

# 3. Run cold import
$importArgs = @($TransferPy, "import")
if ($Project) { $importArgs += @("--project", $Project) }
if ($ConvId) { $importArgs += @("--conv-id", $ConvId) }
if ($File) { $importArgs += @("--file", $File) }
if ($ProjectId) { $importArgs += @("--project-id", $ProjectId) }
if ($Workspace) { $importArgs += @("--workspace", $Workspace) }
if ($Force) { $importArgs += "--force" }
if ($AllowSelf) { $importArgs += "--allow-self" }

Write-Host "Running cold import..." -ForegroundColor Cyan
$importOut = & python @importArgs
if ($LASTEXITCODE -ne 0) {
    throw "Import failed (exit code $LASTEXITCODE)."
}

$result = $importOut | ConvertFrom-Json
Write-Host ""
Write-Host "Import succeeded!" -ForegroundColor Green
Write-Host ("  Title          : {0}" -f $result.title)
Write-Host ("  ConversationId : {0}" -f $result.conversationId)
Write-Host ("  Steps          : {0}" -f $result.stepCount)
Write-Host ("  Target Project : {0} ({1})" -f $result.projectSlug, $result.dstWorkspaceUri)
Write-Host ("  Backup Dir     : {0}" -f $result.backupDir)
if ($result.PSObject.Properties["skippedMedia"] -and $result.skippedMedia -and $result.skippedMedia.Count -gt 0) {
    Write-Host ("  Skipped Media  : {0}" -f ($result.skippedMedia -join ", ")) -ForegroundColor Yellow
}

# 4. Optionally relaunch Antigravity
if ($Relaunch) {
    if ($agyExe -and (Test-Path $agyExe)) {
        Write-Host "Relaunching Antigravity..." -ForegroundColor Cyan
        Start-Process -FilePath $agyExe
    } else {
        Write-Host "Could not locate Antigravity.exe automatically; please reopen Antigravity manually." -ForegroundColor Yellow
    }
}
