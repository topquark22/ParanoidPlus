#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^[a-zA-Z]:\\$')] [string] $Volume
)

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) {
    throw 'Use 64-bit Windows PowerShell for this test.'
}

# This test creates a real VSS snapshot. Use a test volume with sufficient shadow storage.
# All captured output is limited to prototype statistics and process basenames; no ETL.
$watcher = Join-Path (Split-Path $PSScriptRoot -Parent) 'experimental\Watch-ShadowCopyReads.ps1'
$marker = 'ParanoidPlus-ETW-' + [guid]::NewGuid().ToString() + '.dat'
$livePath = Join-Path $Volume $marker
$expectedBytes = 65536
$workspace = Join-Path $env:TEMP ('ParanoidPlus-ETW-Test-' + [guid]::NewGuid().ToString())
$stdout = Join-Path $workspace 'collector.out'
$stderr = Join-Path $workspace 'collector.err'
$shadowId = $null
$child = $null
$fileCreated = $false
$workspaceCreated = $false
$duration = 25
$readerPattern = '^READ .*\bPID=' + $PID + '\b'

try {
    New-Item -ItemType Directory -Path $workspace | Out-Null
    $workspaceCreated = $true
    $stream = [System.IO.File]::Open($livePath, [System.IO.FileMode]::CreateNew)
    $fileCreated = $true
    try {
        $buffer = [byte[]]::new($expectedBytes)
        $stream.Write($buffer, 0, $buffer.Length)
    }
    finally { $stream.Dispose() }

    # Only coordinate with the creation monitor if ParanoidPlus is installed.
    # Do not whitelist WmiPrvSE.exe: it may create unrelated snapshots.
    $installDir = Join-Path $env:LOCALAPPDATA 'ParanoidPlus'
    $stateDir = Join-Path $installDir 'State'
    $testMutex = $null
    $hasTestMutex = $false
    try {
        if ((Test-Path -LiteralPath (Join-Path $installDir 'Alert-ShadowCopy.ps1') -PathType Leaf) -and
            (Test-Path -LiteralPath $stateDir -PathType Container)) {
            try {
                $testMutexName = 'Global\ParanoidPlusShadowCopyTest-' + [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                $testMutex = [System.Threading.Mutex]::new($false, $testMutexName)
                try {
                    $hasTestMutex = $testMutex.WaitOne(10000)
                }
                catch [System.Threading.AbandonedMutexException] {
                    $hasTestMutex = $true
                }
                if (-not $hasTestMutex) {
                    Write-Warning 'Timed out coordinating with the creation monitor; the test may produce a normal creation alert.'
                }
            }
            catch {
                Write-Warning 'Could not coordinate with the creation monitor; the test may produce a normal creation alert.'
            }
        }

        $created = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{
            Volume = $Volume
            Context = 'ClientAccessible'
        }
        if ($created.ReturnValue -ne 0 -or -not $created.ShadowID) {
            throw "VSS test snapshot creation failed: $($created.ReturnValue)"
        }
        $shadowId = $created.ShadowID

        if ($hasTestMutex) {
            try {
                $testWhitelistDir = Join-Path $stateDir 'ShadowCopyTestWhitelist'
                New-Item -ItemType Directory -Path $testWhitelistDir -Force | Out-Null
                $token = Join-Path $testWhitelistDir (([guid]$shadowId).ToString('D') + '.txt')
                Set-Content -LiteralPath $token -Value ([DateTime]::UtcNow.AddMinutes(5).Ticks) -Encoding ASCII
                Write-Host 'Registered a one-shot creation whitelist for the exact test snapshot.'
                # Prune old, unconsumed tokens from previous tests.
                Get-ChildItem -LiteralPath $testWhitelistDir -Filter '*.txt' -File |
                    Where-Object { $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddMinutes(-5) } |
                    ForEach-Object { Remove-Item -LiteralPath $_.FullName -ErrorAction SilentlyContinue }
            }
            catch {
                Write-Warning 'Could not register the test snapshot whitelist; the creation alert remains enabled.'
            }
        }
    }
    finally {
        if ($hasTestMutex) { $testMutex.ReleaseMutex() }
        if ($testMutex) { $testMutex.Dispose() }
    }
    $shadow = Get-CimInstance -ClassName Win32_ShadowCopy | Where-Object { $_.ID -eq $shadowId }
    if (-not $shadow -or -not $shadow.DeviceObject) {
        throw 'Could not identify the newly created VSS test snapshot device.'
    }
    $shadowPath = "$($shadow.DeviceObject)\$marker"

    Write-Host "Starting collector. Expected reader PID: $PID; expected file bytes: $expectedBytes"
    # Windows PowerShell is included with Windows; no execution-policy override.
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -File "{0}" -DurationSeconds {1} -MarkerName "{2}"' -f $watcher, $duration, $marker
    $child = Start-Process -FilePath $powershell -ArgumentList $arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    # Cache the process handle before exit; Start-Process otherwise may return a null ExitCode.
    $childHandle = $child.Handle
    if ($null -eq $childHandle -or $childHandle -eq [IntPtr]::Zero) { throw 'Could not obtain the collector process handle.' }

    $ready = $false
    $deadline = (Get-Date).AddSeconds(45)
    while ((Get-Date) -lt $deadline) {
        if (Select-String -LiteralPath $stdout -Pattern '^READY ' -Quiet -ErrorAction SilentlyContinue) {
            $ready = $true
            break
        }
        if ($child.HasExited) { break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $ready -or $child.HasExited) { throw 'Collector did not become ready.' }

    $liveBytes = [System.IO.File]::ReadAllBytes($livePath).Length
    if ($liveBytes -ne $expectedBytes) { throw 'Unexpected live test file size.' }
    Write-Host "Live control: $liveBytes bytes read. Waiting for collector output..."
    Start-Sleep -Seconds 3
    if ($child.HasExited) { throw 'Collector stopped during the live control.' }
    if (Select-String -LiteralPath $stdout -Pattern $readerPattern -Quiet -ErrorAction SilentlyContinue) {
        throw 'FAIL: a snapshot read was reported for the test reader during the live-only control.'
    }

    # Request more bytes than the file contains, to exercise a short read at EOF.
    $snapshotReadStart = [DateTime]::UtcNow
    $requestBuffer = [byte[]]::new($expectedBytes * 2)
    $shadowStream = [System.IO.File]::OpenRead($shadowPath)
    try { $shadowBytes = $shadowStream.Read($requestBuffer, 0, $requestBuffer.Length) }
    finally { $shadowStream.Dispose() }
    if ($shadowBytes -ne $expectedBytes) { throw 'Unexpected snapshot test file size.' }
    Write-Host "Snapshot control: $shadowBytes bytes read. Waiting for the collector to finish..."
    if (-not $child.WaitForExit(($duration + 15) * 1000)) { throw 'Collector did not stop within its expected duration.' }
    $child.WaitForExit() # Ensure redirected output has finished draining.
    $exitCode = $child.ExitCode
    if ($null -eq $exitCode) { throw 'Collector exited, but its exit code could not be retrieved.' }
    if ($exitCode -ne 0) { throw "Collector exited with code $exitCode." }

    $lines = @(Get-Content -LiteralPath $stdout)
    if (-not ($lines | Where-Object { $_ -match '^SUMMARY ' })) { throw 'Missing collector summary.' }
    $reports = @($lines | Where-Object { $_ -match $readerPattern })
    # A delayed live-control report must not be mistaken for the later snapshot read.
    # Allow one second for differences in the ETW-converted QPC timestamp and wall clock.
    foreach ($line in $reports) {
        if ($line -notmatch '\bFirstReadUtc=(\S+)') { throw 'Missing read timestamp.' }
        $reportedAt = [DateTimeOffset]::Parse($Matches[1]).UtcDateTime
        if ($reportedAt -lt $snapshotReadStart.AddSeconds(-1)) {
            throw 'FAIL: delayed matching read was reported before the deliberate snapshot read.'
        }
    }
    $device = $shadow.DeviceObject -replace '^.*\\', ''
    $verified = @($reports | Where-Object {
        $_ -match ('\bSnapshot=' + [regex]::Escape($device) + '\b') -and
        $_ -match '\bAttribution=IssuingThread\b' -and
        $_ -match '\bImage=(powershell|pwsh)\.exe\b' -and
        $_ -match '\bStatus=0x00000000\b'
    })
    [uint64]$actual = 0
    foreach ($line in $verified) {
        if ($line -match '\bActual=(\d+)\b') { $actual += [uint64]$Matches[1] }
    }
    if ($actual -lt $expectedBytes) { throw "Could not confirm at least $expectedBytes bytes attributed to the issuing thread (observed $actual)." }
    if ($lines | Where-Object { $_ -match '^WARNING ' -or $_ -match '^SUMMARY .*\b(Unsupported|Resets|Invalid|Abandoned|Pending|EventsLost|RealTimeBuffersLost)=[1-9]\d*\b' }) {
        throw 'Collector reported degraded coverage; the test is inconclusive.'
    }
    Write-Host "PASS: live control produced no matching alert; snapshot read attributed to PID $PID; completed bytes $actual."
    if ($actual -ne $expectedBytes) {
        Write-Host 'Observed additional completed I/O (e.g. read-ahead); this is not a network byte count.'
    }
}
finally {
    try {
        if ($child -and -not $child.HasExited) {
            # Let the collector finish its bounded session and stop its own ETW logger.
            if (-not $child.WaitForExit(($duration + 15) * 1000)) {
                Write-Warning 'Collector may still be running. Check the prototype session before stopping it manually.'
            }
        }
        if (Test-Path -LiteralPath $stdout) { Get-Content -LiteralPath $stdout | Write-Host }
        if (Test-Path -LiteralPath $stderr) { Get-Content -LiteralPath $stderr | Write-Host }
    }
    finally {
        try {
            if ($shadowId) {
                # Never remove any pre-existing snapshot.
                Get-CimInstance -ClassName Win32_ShadowCopy | Where-Object { $_.ID -eq $shadowId } | Remove-CimInstance
            }
        }
        finally {
            if ($fileCreated) { Remove-Item -LiteralPath $livePath -ErrorAction Continue }
            if ($workspaceCreated -and (-not $child -or $child.HasExited) -and (Test-Path -LiteralPath $workspace)) {
                Remove-Item -LiteralPath $workspace -Recurse -Force -ErrorAction Continue
            }
        }
    }
}
