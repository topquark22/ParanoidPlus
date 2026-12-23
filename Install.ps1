#Requires -Version 5.1
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use 64-bit Windows PowerShell 5.1 to install ParanoidPlus.'
}
$installDir = Join-Path $env:LOCALAPPDATA 'ParanoidPlus'
$logDir = Join-Path $installDir 'Logs'
$stateDir = Join-Path $installDir 'State'
$sourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

Write-Host "Installing Windows security monitoring for $env:USERDOMAIN\$env:USERNAME"

New-Item -ItemType Directory -Path $installDir -Force | Out-Null
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
New-Item -ItemType Directory -Path $stateDir -Force | Out-Null

# Stop the previous persistent collector before replacing any of its files.
& (Join-Path $sourceDir 'Stop-ShadowCopyReadMonitor.ps1') -InstallDir $installDir

$remoteIdFile = Join-Path $stateDir 'RemoteLogon.lastid'
if (-not (Test-Path $remoteIdFile)) {
    # Begin logging new remote logons; do not backfill the existing Security log.
    $latestSecurityEvent = Get-WinEvent -LogName 'Security' -MaxEvents 1 -ErrorAction Stop
    Set-Content -Path $remoteIdFile -Value $latestSecurityEvent.RecordId
}

# Enable successful application-generated audits (Object Access).
# The GUID avoids dependence on the Windows display language.
& auditpol.exe /set '/subcategory:{0cce9222-69ae-11d9-bed3-505054503030}' /success:enable
if ($LASTEXITCODE -ne 0) {
    throw "Could not enable application-generated auditing (auditpol exit code $LASTEXITCODE)."
}

$shadowIdFile = Join-Path $stateDir 'ShadowCopy.lastid'
if (-not (Test-Path $shadowIdFile)) {
    # Begin logging new shadow copies; do not backfill the existing Security log.
    $latestSecurityEvent = Get-WinEvent -LogName 'Security' -MaxEvents 1 -ErrorAction Stop
    Set-Content -Path $shadowIdFile -Value $latestSecurityEvent.RecordId
}

$scriptNames = @(
    'Check-RemoteLogons.ps1',
    'Alert-RemoteLogon.ps1',
    'Log-ServiceInstall.ps1',
    'Check-ShadowCopies.ps1',
    'Alert-ShadowCopy.ps1',
    'Monitor-ShadowCopyReads.ps1',
    'Run-Hidden.vbs'
)

foreach ($name in $scriptNames) {
    Copy-Item (Join-Path $sourceDir $name) (Join-Path $installDir $name) -Force
}

$etwDir = Join-Path $installDir 'Etw'
New-Item -ItemType Directory -Path $etwDir -Force | Out-Null
foreach ($name in @('ShadowCopyEtw.cs', 'ShadowCopyReadMonitor.cs', 'Test-KernelFileSchema.ps1')) {
    Copy-Item (Join-Path $sourceDir "experimental\$name") (Join-Path $etwDir $name) -Force
}

$whitelistPath = Join-Path $installDir 'ServiceWhitelist.txt'
if (-not (Test-Path $whitelistPath)) {
    Copy-Item (Join-Path $sourceDir 'ServiceWhitelist.txt') $whitelistPath
}

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$pathEntries = @($userPath -split ';' | Where-Object { $_ })
if ($pathEntries -notcontains $installDir) {
    [Environment]::SetEnvironmentVariable(
        'Path',
        (($pathEntries + $installDir) -join ';'),
        'User'
    )
}
if (($env:Path -split ';') -notcontains $installDir) {
    $env:Path += ";$installDir"
}

function Register-EventTask {
    param(
        [Parameter(Mandatory)] [string] $TaskName,
        [Parameter(Mandatory)] [string] $Subscription,
        [Parameter(Mandatory)] [string] $ScriptPath,
        [Parameter(Mandatory)] [ValidateSet('IgnoreNew','Parallel')] [string] $MultipleInstancesPolicy
    )

    $escapedLauncherPath = [System.Security.SecurityElement]::Escape((Join-Path $installDir 'Run-Hidden.vbs'))
    $escapedScriptPath = [System.Security.SecurityElement]::Escape($ScriptPath)
    $escapedSubscription = [System.Security.SecurityElement]::Escape($Subscription)
    $escapedUserId = [System.Security.SecurityElement]::Escape($userId)
    $escapedAuthor = [System.Security.SecurityElement]::Escape("$env:USERDOMAIN\$env:USERNAME")
    $startBoundary = (Get-Date).AddSeconds(-5).ToString('yyyy-MM-ddTHH:mm:ss')

    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>$escapedAuthor</Author>
    <URI>\$TaskName</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>$escapedUserId</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>$MultipleInstancesPolicy</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Triggers>
    <EventTrigger>
      <StartBoundary>$startBoundary</StartBoundary>
      <Enabled>true</Enabled>
      <Subscription>$escapedSubscription</Subscription>
    </EventTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>wscript.exe</Command>
      <Arguments>//B &quot;$escapedLauncherPath&quot; &quot;$escapedScriptPath&quot;</Arguments>
    </Exec>
  </Actions>
</Task>
"@

    Register-ScheduledTask -TaskName $TaskName -Xml $xml -Force | Out-Null
}

$remoteSubscription = @"
<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[(EventID=4624)] and EventData[(Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10')]]</Select></Query></QueryList>
"@

$serviceSubscription = @"
<QueryList><Query Id="0" Path="System"><Select Path="System">*[System[EventID=7045]]</Select></Query></QueryList>
"@

$shadowSubscription = @"
<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[Provider[@Name='VSSAudit'] and (EventID=8222)]]</Select></Query></QueryList>
"@

Register-EventTask `
    -TaskName 'Remote Logon Alert' `
    -Subscription $remoteSubscription `
    -ScriptPath (Join-Path $installDir 'Alert-RemoteLogon.ps1') `
    -MultipleInstancesPolicy 'Parallel'

Register-EventTask `
    -TaskName 'Service Install Logger' `
    -Subscription $serviceSubscription `
    -ScriptPath (Join-Path $installDir 'Log-ServiceInstall.ps1') `
    -MultipleInstancesPolicy 'Parallel'

Register-EventTask `
    -TaskName 'Shadow Copy Alert' `
    -Subscription $shadowSubscription `
    -ScriptPath (Join-Path $installDir 'Alert-ShadowCopy.ps1') `
    -MultipleInstancesPolicy 'Parallel'

# Track the actual PowerShell process, not the asynchronous VBS launcher.
$monitorName = 'Shadow Copy Read Monitor'
$escapedMonitorPath = [System.Security.SecurityElement]::Escape((Join-Path $installDir 'Monitor-ShadowCopyReads.ps1'))
$escapedPowerShell = [System.Security.SecurityElement]::Escape((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))
$escapedUserId = [System.Security.SecurityElement]::Escape($userId)
$escapedAuthor = [System.Security.SecurityElement]::Escape("$env:USERDOMAIN\$env:USERNAME")
$monitorXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>$escapedAuthor</Author>
    <URI>\$monitorName</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>$escapedUserId</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>10</Count>
    </RestartOnFailure>
  </Settings>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>$escapedUserId</UserId>
    </LogonTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>$escapedPowerShell</Command>
      <Arguments>-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File &quot;$escapedMonitorPath&quot;</Arguments>
    </Exec>
  </Actions>
</Task>
"@

$statusPath = Join-Path $stateDir 'ShadowCopyRead.status'
foreach ($name in @('ShadowCopyRead.stop', 'ShadowCopyRead.status')) {
    $path = Join-Path $stateDir $name
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
}
Register-ScheduledTask -TaskName $monitorName -TaskPath '\' -Xml $monitorXml -Force | Out-Null
Start-ScheduledTask -TaskName $monitorName -TaskPath '\'
Write-Host 'Waiting for the persistent ETW collector to become ready...'
$deadline = (Get-Date).AddSeconds(90)
$ready = $false
while ((Get-Date) -lt $deadline) {
    $status = @(Get-Content -LiteralPath $statusPath -ErrorAction SilentlyContinue)
    if ($status -contains 'State=Running' -and (Get-ScheduledTask -TaskName $monitorName -TaskPath '\').State -eq 'Running') {
        $ready = $true
        break
    }
    if ($status -contains 'State=Faulted') { break }
    Start-Sleep -Milliseconds 500
}
if (-not $ready) {
    throw "Persistent read monitor not ready. Inspect $statusPath and $logDir\ShadowCopyRead.log. The scheduled task remains installed."
}

Write-Host
Write-Host 'Installed:'
Write-Host "  $installDir\Check-RemoteLogons.ps1   (manual check; no scheduled task)"
Write-Host "  $installDir\Check-ShadowCopies.ps1  (manual check; no scheduled task)"
Write-Host "  $installDir\ServiceWhitelist.txt     (service alert whitelist)"
Write-Host "  $logDir\RemoteLogon.log              (remote logon log)"
Write-Host "  $logDir\ServiceInstall.log           (service installation log)"
Write-Host "  $logDir\ShadowCopy.log               (shadow copy creation log)"
Write-Host "  $logDir\ShadowCopyRead.log           (completed shadow copy reads)"
Write-Host "  $statusPath   (read monitor heartbeat)"
Write-Host '  Scheduled task: Remote Logon Alert'
Write-Host '  Scheduled task: Service Install Logger'
Write-Host '  Scheduled task: Shadow Copy Alert'
Write-Host '  Scheduled task: Shadow Copy Read Monitor (running)'
Write-Host
Write-Host 'All tasks may run on battery. Event tasks use Parallel; the read monitor uses IgnoreNew.'
Write-Host 'Open a new shell to inherit the persistent PATH change.'
