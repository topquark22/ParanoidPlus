$ErrorActionPreference = 'Stop'
$logDir = Join-Path $env:LOCALAPPDATA 'ParanoidPlus\Logs'
$stateDir = Join-Path $env:LOCALAPPDATA 'ParanoidPlus\State'
$logFile = Join-Path $logDir 'ShadowCopy.log'
$idFile = Join-Path $stateDir 'ShadowCopy.lastid'

New-Item -ItemType Directory -Path $logDir -Force | Out-Null
New-Item -ItemType Directory -Path $stateDir -Force | Out-Null

# Task Scheduler may launch this script in parallel for several nearby events.
$mutexName = 'Global\ParanoidPlusShadowCopy-' + [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$mutex = [System.Threading.Mutex]::new($false, $mutexName)
$hasMutex = $false
$event = $null
$eventCount = 0

try {
    try {
        $hasMutex = $mutex.WaitOne()
    }
    catch [System.Threading.AbandonedMutexException] {
        $hasMutex = $true
    }

    $lastId = 0
    if (Test-Path $idFile) {
        $lastId = [long](Get-Content $idFile)
    }

    # The Security log may have been cleared, resetting its record IDs.
    $latestRecord = Get-WinEvent -LogName 'Security' -MaxEvents 1
    if ($latestRecord.RecordId -lt $lastId) {
        $lastId = 0
    }

    $xpath = "*[System[Provider[@Name='VSSAudit'] and (EventID=8222) and (EventRecordID > $lastId)]]"
    $records = @()
    try {
        $records = @(Get-WinEvent -LogName 'Security' -FilterXPath $xpath -ErrorAction Stop | Sort-Object RecordId)
    }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            throw
        }
    }

    foreach ($record in $records) {
        # Preserve the original VSS audit details without relying on localized field labels.
        try {
            $details = $record.Message
        }
        catch {
            $details = $null
        }
        if (-not $details) {
            $details = $record.ToXml()
        }

        $entry = @"
============================================================
EventRecordID: $($record.RecordId)
Time: $($record.TimeCreated)
Event ID: $($record.Id)
Provider: $($record.ProviderName)

$details

"@
        Add-Content -Path $logFile -Value $entry -Encoding UTF8 -ErrorAction Stop
        Set-Content -Path $idFile -Value $record.RecordId -ErrorAction Stop

        $event = [pscustomobject]@{
            Time     = $record.TimeCreated
            RecordId = $record.RecordId
            Details  = $details
        }
        $eventCount++
    }
}
finally {
    if ($hasMutex) {
        $mutex.ReleaseMutex()
    }
    $mutex.Dispose()
}

if ($event) {
    $message = @"
VOLUME SHADOW COPY CREATED

Time: $($event.Time)
Event Record ID: $($event.RecordId)
New events logged: $eventCount

$($event.Details)

This confirms creation, not access or transfer of the snapshot.
"@

    $alertErrorFile = Join-Path $logDir 'ShadowCopy.alert-errors.log'

    try {
        [Console]::Beep(700, 500)
        [Console]::Beep(1200, 500)
    }
    catch {
        Add-Content -Path $alertErrorFile -Value "$(Get-Date -Format o) Sound failed: $_" -Encoding UTF8 -ErrorAction SilentlyContinue
    }

    try {
        # Request a topmost warning on the interactive desktop.
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ParanoidPlusShadowCopyAlert {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int MessageBox(IntPtr window, string text, string caption, uint flags);
}
'@
        # MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST
        $result = [ParanoidPlusShadowCopyAlert]::MessageBox(
            [IntPtr]::Zero,
            $message,
            'Shadow Copy Alert',
            0x00050030
        )
        if ($result -eq 0) {
            throw 'Windows MessageBox returned a failure result.'
        }
    }
    catch {
        Add-Content -Path $alertErrorFile -Value "$(Get-Date -Format o) Popup failed: $_" -Encoding UTF8 -ErrorAction SilentlyContinue
    }
}
