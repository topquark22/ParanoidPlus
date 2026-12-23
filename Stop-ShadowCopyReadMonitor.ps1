#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $InstallDir
)

$ErrorActionPreference = 'Stop'
$taskName = 'Shadow Copy Read Monitor'
$monitor = Join-Path $InstallDir 'Monitor-ShadowCopyReads.ps1'
$task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
if ($task) {
    if (-not (Test-Path -LiteralPath $monitor -PathType Leaf)) {
        throw 'Read monitor task exists but its installed script is missing; inspect before replacing it.'
    }
    if (-not ($task.Actions | Where-Object { $_.Arguments -like ('*"' + [System.Management.Automation.WildcardPattern]::Escape($monitor) + '"*') })) {
        throw 'Read monitor task does not reference the expected installed monitor; refusing to stop it.'
    }
    $wasRunning = $task.State -eq 'Running'
    Disable-ScheduledTask -TaskName $taskName -TaskPath '\' | Out-Null
    Set-Content -LiteralPath (Join-Path $InstallDir 'State\ShadowCopyRead.stop') -Value 'Stop' -Encoding ASCII
    if ($wasRunning) {
        $deadline = (Get-Date).AddSeconds(25)
        $statusPath = Join-Path $InstallDir 'State\ShadowCopyRead.status'
        while ((Get-Date) -lt $deadline) {
            $status = @(Get-Content -LiteralPath $statusPath -ErrorAction SilentlyContinue)
            if ($status -contains 'State=Stopped' -or $status -contains 'State=Faulted') { break }
            Start-Sleep -Milliseconds 500
        }
    }
    # A disabled task can still have a running instance. Stop it if necessary;
    # the mutex check below must succeed before files can be replaced.
    Stop-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
}

if (Test-Path -LiteralPath $monitor -PathType Leaf) {
    # Use a separate host so the old collector assembly is not loaded into the
    # installer, and recover only the dedicated session after acquiring its mutex.
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $powershell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $monitor -StopOrphan
    if ($LASTEXITCODE -ne 0) {
        throw "Read monitor session cleanup failed (exit code $LASTEXITCODE)."
    }
}

if (Test-Path -LiteralPath $monitor -PathType Leaf) {
    Set-Content -LiteralPath (Join-Path $InstallDir 'State\ShadowCopyRead.status') -Value @(
        'State=Stopped', ('UpdatedUtc=' + [DateTime]::UtcNow.ToString('o'))
    ) -Encoding ASCII
}
