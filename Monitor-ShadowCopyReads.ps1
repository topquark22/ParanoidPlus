#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [switch] $SelfTest,
    [switch] $StopOrphan
)

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use 64-bit Windows PowerShell 5.1 for the read monitor.'
}

$installDir = Join-Path $env:LOCALAPPDATA 'ParanoidPlus'
$logDir = Join-Path $installDir 'Logs'
$stateDir = Join-Path $installDir 'State'
$etwDir = Join-Path $PSScriptRoot 'Etw'
if (-not (Test-Path -LiteralPath $etwDir -PathType Container)) {
    $etwDir = Join-Path $PSScriptRoot 'experimental'
}

# Compile together in a fresh Windows PowerShell host (the prototype loads only
# the shared decoder in its own independent host).
try {
    if (-not ('ParanoidPlus.Experimental.ShadowCopyEtw' -as [type])) {
        Add-Type -Path @(
            (Join-Path $etwDir 'ShadowCopyEtw.cs'),
            (Join-Path $etwDir 'ShadowCopyReadMonitor.cs')
        )
    }
    if ($StopOrphan) {
        [ParanoidPlus.Experimental.ShadowCopyEtw]::StopOrphanedMonitorSession()
        return
    }

    . (Join-Path $etwDir 'Test-KernelFileSchema.ps1')
    Test-KernelFileSchema
    if ($SelfTest) {
        [ParanoidPlus.Experimental.ShadowCopyEtw]::MonitorSelfTest()
        return
    }
}
catch {
    if (-not $StopOrphan -and -not $SelfTest) {
        $errorLine = [DateTime]::UtcNow.ToString('o') + ' ERROR Monitor initialization: ' + ($_.Exception.Message -replace '[\r\n]', ' ')
        Add-Content -LiteralPath (Join-Path $logDir 'ShadowCopyRead.log') -Value $errorLine -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $stateDir 'ShadowCopyRead.status') -Value @(
            'State=Faulted', ('UpdatedUtc=' + [DateTime]::UtcNow.ToString('o')), "PID=$PID"
        ) -Encoding ASCII
    }
    throw
}

[ParanoidPlus.Experimental.ShadowCopyEtw]::RunPersistent($logDir, $stateDir)
