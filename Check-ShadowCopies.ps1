param(
    [switch] $All
)

$timeFilter = ''
if ($All) {
    $firstEvent = Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop
    Write-Host "Checking shadow copy creation events since $($firstEvent.TimeCreated) (oldest retained Security event)..."
}
else {
    $bootTime = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    Write-Host "Last boot: $bootTime"
    Write-Host "Checking shadow copy creation events since boot..."

    $sinceUtc = $bootTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $timeFilter = " and TimeCreated[@SystemTime >= '$sinceUtc']"
}
Write-Host

$xpath = "*[System[Provider[@Name='VSSAudit'] and (EventID=8222)$timeFilter]]"

$events = @()
try {
    $events = @(Get-WinEvent -LogName Security -FilterXPath $xpath -ErrorAction Stop | Sort-Object RecordId)
}
catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
        throw
    }
}

foreach ($event in $events) {
    try {
        $details = $event.Message
    }
    catch {
        $details = $null
    }
    if (-not $details) {
        $details = $event.ToXml()
    }

    Write-Output @"
============================================================
EventRecordID: $($event.RecordId)
Time: $($event.TimeCreated)
Event ID: $($event.Id)
Provider: $($event.ProviderName)

$details

"@
}

if (-not $events) {
    if ($All) {
        Write-Host 'No VSSAudit Event 8222 creation events in the retained Security log.'
    }
    else {
        Write-Host 'No VSSAudit Event 8222 creation events since the last reboot.'
    }
    Write-Host 'An empty result does not establish that no shadow copies were created.'
}
