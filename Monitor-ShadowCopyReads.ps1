#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [switch] $SelfTest,
    [switch] $StopOrphan,
    [switch] $FailureNotification
)

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use 64-bit Windows PowerShell 5.1 for the read monitor.'
}

$installDir = Join-Path $env:LOCALAPPDATA 'ParanoidPlus'
$logDir = Join-Path $installDir 'Logs'
$stateDir = Join-Path $installDir 'State'
$etwDir = Join-Path $PSScriptRoot 'Etw'

# Notification-only mode also permits testing the failure sound and popup
# without starting, stopping or changing the running collector.
if ($FailureNotification) {
    try {
        [Console]::Beep(700, 350)
        [Console]::Beep(700, 350)
    }
    catch { Write-Warning 'Monitor failure sound could not be played.' }
    $shell = New-Object -ComObject WScript.Shell
    [void] $shell.Popup("Shadow-copy read monitoring has failed and may be unavailable. Inspect ShadowCopyRead.log and the monitor status.", 60, "ParanoidPlus - Monitor Failure", 0x50030)
    return
}

# Dispatch failure notification in a separate process so dismissing a popup
# cannot delay Task Scheduler's automatic restart.
function Send-MonitorFailureAlert {
    Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -WindowStyle Hidden -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned',
        '-File', ('"{0}"' -f $PSCommandPath), '-FailureNotification'
    )
}

# Compile together in a fresh Windows PowerShell host (the standalone collector loads only
# the shared decoder in its own independent host).
$initializing = $true
try {
    if (-not ('ParanoidPlus.Etw.ShadowCopyEtw' -as [type])) {
        Add-Type -Path @(
            (Join-Path $etwDir 'ShadowCopyEtw.cs'),
            (Join-Path $etwDir 'ShadowCopyReadMonitor.cs')
        )
    }
    if ($StopOrphan) {
        [ParanoidPlus.Etw.ShadowCopyEtw]::StopOrphanedMonitorSession()
        return
    }

    . (Join-Path $etwDir 'Test-KernelFileSchema.ps1')
    Test-KernelFileSchema
    if ($SelfTest) {
        [ParanoidPlus.Etw.ShadowCopyEtw]::MonitorSelfTest()
        return
    }
    $initializing = $false
    [ParanoidPlus.Etw.ShadowCopyEtw]::RunPersistent($logDir, $stateDir)
}
catch {
    $failure = $_
    if (-not $StopOrphan -and -not $SelfTest) {
        $logPath = Join-Path $logDir 'ShadowCopyRead.log'
        try {
            $phase = if ($initializing) { 'initialization' } else { 'execution' }
            $errorLine = [DateTime]::UtcNow.ToString('o') + " ERROR Monitor ${phase}: " + ($failure.Exception.Message -replace '[\r\n]', ' ')
            Add-Content -LiteralPath $logPath -Value $errorLine -Encoding UTF8
            if ($initializing) {
                Set-Content -LiteralPath (Join-Path $stateDir 'ShadowCopyRead.status') -Value @(
                    'State=Faulted', ('UpdatedUtc=' + [DateTime]::UtcNow.ToString('o')), "PID=$PID"
                ) -Encoding ASCII
            }
        }
        catch { Write-Warning 'Could not write monitor failure diagnostics.' }
        try {
            Send-MonitorFailureAlert
            Add-Content -LiteralPath $logPath -Value ([DateTime]::UtcNow.ToString('o') + ' ALERT Kind=MonitorFailure Dispatched=True') -Encoding UTF8
        }
        catch { Write-Warning 'Could not dispatch or log monitor failure notification.' }
    }
    throw $failure
}
