$ErrorActionPreference = 'Stop'
$logDir = Join-Path $env:LOCALAPPDATA 'ParanoidPlus\Logs'
$stateDir = Join-Path $env:LOCALAPPDATA 'ParanoidPlus\State'
$logFile = Join-Path $logDir 'ShadowCopy.log'
$idFile = Join-Path $stateDir 'ShadowCopy.lastid'
$testWhitelistDir = Join-Path $stateDir 'ShadowCopyTestWhitelist'
$testMutexName = 'Global\ParanoidPlusShadowCopyTest-' + [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# Match only the exact Shadow ID insertion field in the observed VSSAudit 8222 schema.
# Unknown schemas, stale tokens and registration failures must still produce alerts.
function Get-TestWhitelistMatch {
    param($Record)

    try {
        if ($Record.Properties.Count -ne 10) { return }
        $snapshotId = [guid]::Empty
        if (-not [guid]::TryParse([string]$Record.Properties[5].Value, [ref]$snapshotId) -or
            $snapshotId -eq [guid]::Empty) { return }

        $token = Join-Path $testWhitelistDir ($snapshotId.ToString('D') + '.txt')
        if (-not (Test-Path -LiteralPath $token -PathType Leaf)) { return }

        [long]$expires = 0
        $now = [DateTime]::UtcNow
        if (-not [long]::TryParse((Get-Content -LiteralPath $token -Raw).Trim(), [ref]$expires) -or
            $expires -le $now.Ticks -or $expires -gt $now.AddMinutes(5).Ticks) { return }

        # Consume before suppressing; if logging fails, a retry alerts normally.
        Remove-Item -LiteralPath $token -ErrorAction Stop
        return $token
    }
    catch {
        # Fail closed: an unavailable or invalid whitelist never suppresses an alert.
        return
    }
}

# Only suppress creation notifications from the installing user's genuine
# Windows System Protection executable, never a general-purpose VSS broker.
function Get-SystemProtectionWhitelistMatch {
    param($Record)

    try {
        if ($Record.Id -ne 8222 -or $Record.ProviderName -ne 'VSSAudit' -or
            $Record.Properties.Count -ne 10) { return }

        $expectedPath = Join-Path ([Environment]::SystemDirectory) 'SystemPropertiesProtection.exe'
        $imagePath = [string]$Record.Properties[3].Value
        if (-not [string]::Equals($imagePath, $expectedPath, [StringComparison]::OrdinalIgnoreCase)) { return }

        $userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ([string]$Record.Properties[0].Value -ne $userSid) { return }

        $providerId = [guid]::Empty
        if (-not [guid]::TryParse([string]$Record.Properties[6].Value, [ref]$providerId) -or
            $providerId -ne [guid]'b5946137-7b9f-4925-af80-51abd60b20d5') { return }

        # Verify the file at the exact system path, including catalog signatures.
        # A missing, unsigned, untrusted or non-Microsoft file must still alert.
        $signature = Get-AuthenticodeSignature -LiteralPath $expectedPath -ErrorAction Stop
        if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate -or
            -not $signature.IsOSBinary) { return }
        if ($signature.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)O=Microsoft Corporation(?:,|$)') { return }

        return 'Windows System Protection (Microsoft-signed SystemPropertiesProtection.exe)'
    }
    catch {
        # Unknown or unverifiable requesters must still produce an alert.
        return
    }
}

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

    # The creation audit can arrive before Invoke-CimMethod returns the test's ShadowID.
    # Wait briefly for the test to register it, never indefinitely for a hanging test.
    $testRegistrationReady = $false
    if ($records.Count -gt 0) {
        $testMutex = $null
        $hasTestMutex = $false
        try {
            $testMutex = [System.Threading.Mutex]::new($false, $testMutexName)
            try {
                $hasTestMutex = $testMutex.WaitOne(10000)
            }
            catch [System.Threading.AbandonedMutexException] {
                $hasTestMutex = $true
            }
            $testRegistrationReady = $hasTestMutex
        }
        catch {
            $testRegistrationReady = $false
        }
        finally {
            if ($hasTestMutex) { $testMutex.ReleaseMutex() }
            if ($testMutex) { $testMutex.Dispose() }
        }
    }

    foreach ($record in $records) {
        $testToken = $null
        if ($testRegistrationReady) {
            $testToken = Get-TestWhitelistMatch -Record $record
        }
        $systemProtectionMatch = Get-SystemProtectionWhitelistMatch -Record $record
        $whitelisted = if ($testToken -or $systemProtectionMatch) { 'Yes' } else { 'No' }
        $whitelistMatch = if ($testToken) {
            'ETW collector test snapshot ' + [System.IO.Path]::GetFileNameWithoutExtension($testToken)
        } elseif ($systemProtectionMatch) {
            $systemProtectionMatch
        } else { 'None' }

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
Whitelisted: $whitelisted
Whitelist Match: $whitelistMatch

$details

"@
        Add-Content -Path $logFile -Value $entry -Encoding UTF8 -ErrorAction Stop
        Set-Content -Path $idFile -Value $record.RecordId -ErrorAction Stop

        if ($whitelisted -eq 'Yes') {
            continue
        }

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
New non-whitelisted events logged: $eventCount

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
