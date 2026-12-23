#Requires -RunAsAdministrator

param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z]:\\$')]
    [string] $Volume
)

$ErrorActionPreference = 'Stop'
$logFile = Join-Path $env:LOCALAPPDATA 'ParanoidPlus\Logs\ShadowCopy.log'
$shadowId = $null
$testStart = Get-Date

Write-Host "Creating a local VSS test snapshot of $Volume (no snapshot files will be read or transferred)."

try {
    $result = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{
        Volume = $Volume
        Context = 'ClientAccessible'
    }
    if ($result.ReturnValue -ne 0 -or -not $result.ShadowID) {
        throw "Shadow copy creation failed with return value $($result.ReturnValue)."
    }

    $shadowId = [string]$result.ShadowID
    $shadowGuid = ([guid]$shadowId).ToString()
    Write-Host "Created snapshot: $shadowId"
    Write-Host 'Waiting up to 30 seconds for the audit event and ParanoidPlus log entry...'

    $deadline = (Get-Date).AddSeconds(30)
    $auditEvent = $null
    $logged = $false
    do {
        try {
            $auditEvent = Get-WinEvent -FilterHashtable @{
                LogName = 'Security'
                Id = 8222
                StartTime = $testStart
            } -ErrorAction Stop | Where-Object {
                $_.ProviderName -eq 'VSSAudit' -and $_.ToXml() -match [regex]::Escape($shadowGuid)
            } | Select-Object -First 1
        }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
                throw
            }
        }

        if ($auditEvent -and (Test-Path $logFile)) {
            $logged = Select-String -Path $logFile -Pattern $shadowGuid -SimpleMatch -Quiet
        }
        if (-not $logged) {
            Start-Sleep -Seconds 1
        }
    } while (-not $logged -and (Get-Date) -lt $deadline)

    if (-not $auditEvent) {
        throw 'No matching VSSAudit Event 8222 was found.'
    }
    Write-Host "Found VSSAudit Event 8222 (Record ID $($auditEvent.RecordId))."

    if (-not $logged) {
        throw 'ParanoidPlus did not log the test snapshot within the timeout.'
    }
    # The WMI/CIM creation test must not be suppressed by the System Protection rule.
    $entry = (Get-Content -LiteralPath $logFile -Raw) -split '(?m)^={60}\r?$' |
        Where-Object {
            $_ -match ('(?m)^EventRecordID: ' + $auditEvent.RecordId + '\r?$') -and
            $_ -match [regex]::Escape($shadowGuid)
        } | Select-Object -Last 1
    if (-not $entry -or $entry -notmatch '(?m)^Whitelisted: No\r?$') {
        throw 'The generic WMI/CIM snapshot creation was unexpectedly whitelisted.'
    }
    Write-Host 'ParanoidPlus logged the test snapshot without whitelisting. Verify the two-tone alert and warning dialog.'
}
finally {
    if ($shadowId) {
        # Never remove unrelated or pre-existing snapshots.
        $testShadow = @(Get-CimInstance -ClassName Win32_ShadowCopy |
            Where-Object { $_.ID -eq $shadowId })
        if ($testShadow.Count -eq 1) {
            Remove-CimInstance -InputObject $testShadow[0] -Confirm:$false -ErrorAction Stop
            Write-Host "Removed test snapshot: $shadowId"
        }
        elseif ($testShadow.Count -eq 0) {
            Write-Warning "Test snapshot $shadowId is no longer present."
        }
        else {
            throw "Unexpected duplicate matches for test snapshot $shadowId; no snapshot was removed."
        }
    }
}
