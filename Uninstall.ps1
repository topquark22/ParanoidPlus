#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'

$installDir = Join-Path $env:LOCALAPPDATA 'ParanoidPlus'
& (Join-Path $PSScriptRoot 'Stop-ShadowCopyReadMonitor.ps1') -InstallDir $installDir

foreach ($taskName in @('Shadow Copy Read Monitor', 'Remote Logon Alert', 'Service Install Logger', 'Shadow Copy Alert')) {
    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        Write-Host "Removed scheduled task: $taskName"
    }
}

Write-Host
Write-Host 'The %LOCALAPPDATA%\ParanoidPlus directory, logs, user PATH entry, CurrentUser execution policy, and application-generated auditing policy were left unchanged.'
Write-Host 'Remove or change those manually if desired.'
