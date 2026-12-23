# ParanoidPlus

ParanoidPlus is a small Windows monitoring toolkit for four things that are easy to miss during normal desktop use:

- successful **Type 3 (Network)** and **Type 10 (RemoteInteractive/RDP)** logons;
- installation of new Windows services, with extra attention given to service registrations that look unusual;
- creation of volume shadow copies, including through the WMI/CIM interface;
- successful completed reads from volume shadow copies, using real-time kernel ETW.

It is intentionally simple. ParanoidPlus uses Windows Event Logs, PowerShell, Task Scheduler, and a small C# real-time ETW collector. It does not install a driver or Windows service.

## What it installs

Scripts and configuration live under:

```text
%LOCALAPPDATA%\ParanoidPlus
```

Runtime data is kept in dedicated subdirectories:

```text
%LOCALAPPDATA%\ParanoidPlus\Logs
%LOCALAPPDATA%\ParanoidPlus\State
```

The installer adds the script directory to the current user's `PATH`.

ParanoidPlus has six monitoring scripts:

| File | Purpose |
| --- | --- |
| `Check-RemoteLogons.ps1` | Manual report of successful Type 3 and Type 10 logons since the last reboot, or all retained logons with `-All`. |
| `Alert-RemoteLogon.ps1` | Invoked by Task Scheduler when a matching Event 4624 occurs; logs new matching events and produces an audible warning and desktop dialog. |
| `Log-ServiceInstall.ps1` | Invoked on Event 7045; skips whitelisted services, logs other service installations, and alerts when an installation meets suspicious heuristics. |
| `Check-ShadowCopies.ps1` | Manual report of VSSAudit Event 8222 creation events since the last reboot, or all retained creation events with `-All`. |
| `Alert-ShadowCopy.ps1` | Invoked on VSSAudit Event 8222; logs all new matching creation events and produces an audible warning and desktop dialog. |
| `Monitor-ShadowCopyReads.ps1` | Persistent real-time ETW read monitor; logs completed reads and warns audibly and visually. |
| `ServiceWhitelist.txt` | User-editable service-name whitelist; matching services are skipped entirely. |

Four scheduled tasks are created:

```text
Remote Logon Alert
Service Install Logger
Shadow Copy Alert
Shadow Copy Read Monitor
```

`Check-RemoteLogons.ps1` and `Check-ShadowCopies.ps1` are deliberately **not** scheduled tasks.

## Installation

1. Download or clone this repository.
2. Open **64-bit Windows PowerShell 5.1 as Administrator**.
3. From the repository directory, run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Install.ps1
```

`Install.ps1`:

- creates `%LOCALAPPDATA%\ParanoidPlus` plus `Logs` and `State` subdirectories;
- initializes the remote-logon and shadow-copy cursors on first install (without overwriting them on upgrades);
- enables success auditing for Object Access > Audit Application Generated, using the audit subcategory GUID and leaving failure auditing unchanged;
- stops the previous read monitor and cleans up its dedicated ETW session before replacing files;
- copies the monitoring scripts and ETW source there;
- creates `ServiceWhitelist.txt` on first install without overwriting later local edits;
- adds that directory to the user's persistent `PATH`;
- creates the three event-driven tasks and the persistent `Shadow Copy Read Monitor` logon task;
- starts the read monitor immediately and waits for its readiness heartbeat;
- allows all tasks to run on battery power;
- sets multiple-instance handling to `Parallel` for event tasks and `IgnoreNew` for the persistent monitor, with no execution time limit and up to ten failure restarts at one-minute intervals.

The process-scoped `Bypass` used to launch the installer applies only to that PowerShell session.

## Remote logon monitoring

Windows Security Event **4624** records successful logons. ParanoidPlus watches for:

- **Logon Type 3** — Network
- **Logon Type 10** — RemoteInteractive / RDP

The real-time task uses an event subscription equivalent to:

```text
*[System[EventID=4624] and EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10']]
```

When one occurs, `Alert-RemoteLogon.ps1` sounds three 1200 Hz beeps and displays a topmost warning dialog with the time, account, source address, source port, and logon type. If the sound or popup raises an error, the script records it in `Logs\RemoteLogon.alert-errors.log`; a visible dialog still requires an interactive Windows desktop.

The same task writes **each new matching event** to:

```text
%LOCALAPPDATA%\ParanoidPlus\Logs\RemoteLogon.log
```

Each entry includes the Event Record ID, timestamp, logon type, account, source IP and port, workstation, and authentication package. The last successfully logged Event Record ID is stored in:

```text
%LOCALAPPDATA%\ParanoidPlus\State\RemoteLogon.lastid
```

The cursor and a per-user mutex prevent overlapping task instances from recording the same event repeatedly. A popup shows the latest newly processed logon; all matching events are logged. On first installation, the cursor starts at the current Security log position, so earlier logons are not backfilled. Reinstallation preserves the existing cursor and log. Logon events that have already expired from the Windows Security log cannot be recovered.

For a manual check at any time:

```powershell
Check-RemoteLogons.ps1
```

By default, the script limits its report to events since the most recent Windows boot. To search all successful Type 3 and Type 10 logons still retained in the Windows Security event log, including those from before the last reboot:

```powershell
Check-RemoteLogons.ps1 -All
```

The `-All` switch reports the timestamp of the oldest retained Security event, but does not recover events that Windows has already overwritten or cleared. Both modes filter by event ID and logon type within the Windows Event Log query.

### Testing the Type 3 alert

A reusable test script is available:

```powershell
.\test\Test-RemoteLogonAlert.ps1
```

It uses `net.exe`'s password prompt, so the password is not read or stored by the script.

An authenticated localhost SMB connection can be used for a controlled test.

First remove any existing mapping:

```cmd
net use \\localhost\IPC$ /delete
```

Then create a fresh connection:

```cmd
net use \\localhost\IPC$ /user:%COMPUTERNAME%\%USERNAME% *
```

A fresh Type 3 logon should be recorded in `Logs\RemoteLogon.log` and the alert task should run.

Clean up afterward:

```cmd
net use \\localhost\IPC$ /delete
```

Windows may reuse an existing SMB session, so deleting the old mapping first is important when repeating this test.

## Service-installation monitoring

Windows System Event **7045** records service installation.

`Log-ServiceInstall.ps1` records each new non-whitelisted 7045 event in:

```text
%LOCALAPPDATA%\ParanoidPlus\Logs\ServiceInstall.log
```

It also keeps the last processed Event Record ID in:

```text
%LOCALAPPDATA%\ParanoidPlus\State\ServiceInstall.lastid
```

Every log entry contains:

- Event Record ID;
- timestamp;
- `Suspicious: Yes` or `Suspicious: No`;
- the reasons for the classification;
- service name;
- service file/path;
- the original Event 7045 message.

### Suspicious-service heuristics

An installation is marked suspicious when one or more of the current heuristics match, including:

- the service binary is under a user-writable location such as `Users`, `AppData`, `Temp`, or `Downloads`;
- the referenced executable or driver exists but does not have a valid Authenticode signature;
- the service name resembles common remote-access software.

A `Suspicious: Yes` result means **inspect this event**. It does not prove malware.

Suspicious events produce an audible warning and a desktop dialog. Ordinary service installations are logged without a popup.

### Service alert whitelist

Alert exclusions are kept outside the PowerShell script in:

```text
%LOCALAPPDATA%\ParanoidPlus\ServiceWhitelist.txt
```

The repository copy of `ServiceWhitelist.txt` is used only to seed the file on first installation. After that, the installed whitelist is entirely under user-administrator control: installation, reinstallation, and upgrades do not overwrite it or merge repository defaults into it. Changes to the repository copy therefore do not propagate to an existing installation.

The file contains one PowerShell wildcard pattern per line, matched against the Windows service name. Blank lines and lines beginning with `#` are ignored. A matching service is skipped entirely: it is not written to `ServiceInstall.log` and does not produce the suspicious-service popup.

For WireGuard, match the service name exactly as Windows Event 7045 reports it. On current WireGuard for Windows installations, the event uses a human-readable name such as:

```text
WireGuard Tunnel: tunnelName
```

so the appropriate wildcard rule is:

```text
WireGuard Tunnel:*
```

Do not use `WireGuardTunnel$*` for this purpose. That resembles WireGuard's internal service identifier, but ParanoidPlus matches the `Service Name:` field from Event 7045, where the observed name is `WireGuard Tunnel: <tunnel-name>`.

To add another known service family, edit `ServiceWhitelist.txt`, for example:

```text
# Known internal service
MyKnownService*
```

Changes take effect the next time the service-install logger runs; no task reinstall is required.

### Testing the suspicious-service alert

A reusable test script is available for elevated PowerShell:

```powershell
.\test\Test-ServiceInstallAlert.ps1
```

It creates a unique temporary service, waits five seconds for the Event 7045 task, and then cleans up automatically.

A harmless test can be performed by copying a signed Windows executable to `%TEMP%` and registering it as a demand-start service. The service does not need to be started.

Run in elevated PowerShell:

```powershell
$testDir = "$env:TEMP\RemoteServiceTest"
New-Item -ItemType Directory -Path $testDir -Force | Out-Null
Copy-Item "$env:WINDIR\System32\cmd.exe" "$testDir\remoteagent.exe" -Force

sc.exe create SuspiciousServiceTest `
    binPath= "`"$testDir\remoteagent.exe`" /c exit 0" `
    start= demand
```

Because the executable is under `%TEMP%`, ParanoidPlus should classify the event as suspicious, write it to the log, and display the warning.

Do **not** start the test service.

Clean up:

```powershell
sc.exe delete SuspiciousServiceTest
Remove-Item "$testDir" -Recurse -Force
```

If you repeat the test immediately, use a new service name if Windows is still holding the previous service registration open.

## Volume shadow copy monitoring

ParanoidPlus v1.4 monitors **Security Event 8222** from provider `VSSAudit`. It logs each new matching event and produces an audible warning (700 Hz followed by 1200 Hz) and a topmost desktop dialog. This detects audited shadow copy creation even when no command-line VSS utility is invoked; a controlled `Win32_ShadowCopy.Create` WMI/CIM test on Windows 11 Pro generated this event.

The event includes the recorded requester process, user account, snapshot ID, source volume and other snapshot information. The full event message is retained locally without reading any files from the snapshot. If message rendering is unavailable, the event XML is used instead. The log can contain usernames, SIDs, machine names, paths and volume identifiers; redact these before sharing.

```text
%LOCALAPPDATA%\ParanoidPlus\Logs\ShadowCopy.log
%LOCALAPPDATA%\ParanoidPlus\State\ShadowCopy.lastid
```

The cursor is initialized to the current Security log position on first installation and preserved on upgrades. A per-user mutex prevents parallel task instances from processing the same records concurrently. Every new matching event is logged before any popup is displayed; if several arrive together, the popup shows the latest one and the number logged. A visible dialog requires the interactive Windows desktop.

Every creation event is logged, including whitelisted events. The creation sound and popup are suppressed only for the following narrowly scoped rules:

- The ETW test registers an exact one-shot snapshot GUID.
- The installing user's Windows System Protection GUI (`SystemPropertiesProtection.exe`): the Event 8222 requester must match the exact Windows System32 executable path, the current user's SID and the Microsoft Software Shadow Copy provider. The executable must also have a valid Microsoft Windows OS signature on disk; unknown or unverifiable requesters still alert.

These rules do not suppress any shadow copy read alerts. In particular, Windows Update, other automatic restore-point requesters and general-purpose WMI or service-host processes are not blanket-whitelisted. The System Protection rule identifies a known requester, not the intent of the operation or the integrity of a running process.

A WMI/CIM request may be attributed to `WmiPrvSE.exe` instead of the initiating application, so the recorded executable is not always the original caller. A creation event does not establish that anyone accessed or transmitted snapshot data. Native COM/C++ requester coverage has not yet been independently tested.

To check creation events manually (not the current snapshot inventory):

```powershell
Check-ShadowCopies.ps1
Check-ShadowCopies.ps1 -All
```

The default is since the last boot; `-All` reports all creation events still retained in the Security log. An empty report does not prove that no shadow copies were created.

The installer enables the required success auditing. To inspect it manually on English Windows:

```powershell
auditpol /get /subcategory:"Application Generated"
```

Group Policy or later audit-policy changes may override this setting. The audit setting applies to other application-generated security events too and may increase Security log usage.

### Testing the shadow copy alert

From an elevated Windows PowerShell prompt in the repository, after installing ParanoidPlus:

```powershell
.\test\Test-ShadowCopyAlert.ps1 -Volume C:\
```

Specify a local NTFS test volume explicitly; prefer a disposable volume if available. This creates a real local snapshot through WMI/CIM (not a System Restore point), so it consumes shadow storage and Windows may reclaim older snapshots if storage is exhausted. No snapshot files are opened or transferred. The test waits for the matching Event 8222 and the ParanoidPlus log entry, then removes only the snapshot it created by its exact ID. Check the audible alert and popup manually.

To test the System Protection whitelist, create a restore point using the Windows System Protection GUI as the installing user. When an Event 8222 is emitted for the verified System32 executable, its entry in `ShadowCopy.log` should say `Whitelisted: Yes` and `Whitelist Match: Windows System Protection (Microsoft-signed SystemPropertiesProtection.exe)`, without the creation sound or popup. System Restore may decline to create a new restore point; do not change its creation-frequency policy just to test this rule. The generic WMI/CIM test above must still log `Whitelisted: No` and produce the normal alert.

The WMI/CIM creation test on Windows 11 Pro produced Event 8222, but deletion of that test snapshot produced no VSSAudit event. Deletion, exposure and network transfer are not detected by the creation monitor.

## Volume shadow copy read monitoring (v1.5)

The dedicated `Shadow Copy Read Monitor` task runs continuously while the installing
administrator is signed in. It starts immediately after installation and at later
logons, including on battery. It owns the real-time ETW session
`ParanoidPlus-VssEtw-Monitor`; no raw ETL file is created. The shared C# decoder
correlates Kernel-File Event 15 (read request) with Event 24 (operation completion),
including successful positive completed bytes and, when available, the verified
issuing-thread process identity. It does not need a preceding Event 8222.

```text
%LOCALAPPDATA%\ParanoidPlus\Logs\ShadowCopyRead.log
%LOCALAPPDATA%\ParanoidPlus\State\ShadowCopyRead.status
```

Every confirmed interval is logged with UTC time, snapshot device number, PID,
header PID, attribution confidence, process start time, executable basename,
read count, requested bytes and actual completed bytes. File names, file contents,
full executable paths and command lines are not logged. Error messages may contain
local paths; redact identifying details before sharing logs. Logs rotate at 10 MiB
with three retained archives. The status file includes a heartbeat (every ten
seconds), state, process ID and loss/correlation counters.

The first confirmed read for each device/process identity is eligible for an
alert; new activity after 30 seconds of inactivity or sustained activity after
five minutes is eligible again. Eligible reports open a fixed two-second
notification window which includes subsequent read reports, even from other
processes or snapshot devices. At the end of the window, the next collector poll
queues one distinct 1200/700/1200 Hz audible alert and one topmost popup summarizing
the reads, identities and completed bytes. All original `READ` records are still
written immediately and separately, regardless of alert consolidation.

Each read notification is logged once as `ALERT Kind=Read Batch=...`, with
`ALERT-MEMBER` records linked by batch ID. The popup displays up to eight identity
groups; the alert log retains up to 128 groups per batch, with counts for omitted
reports. Every underlying `READ` record remains in the read log. Separate bounded
sound and popup queues keep dialogs from blocking tracing. Queue overflow and
notification failures are logged. Correlation resets (including ETW trace loss)
produce silent coverage warnings in the log, with the last reset reason and
cumulative counts by cause. These warnings are not evidence of malicious activity,
but a reset can leave already-open handles untracked. A genuine monitor failure
dispatches a best-effort notification with two distinct 700 Hz beeps and
a `ParanoidPlus - Monitor Failure` popup. The task can restart without waiting
for the failure popup to be dismissed. Restarting after finding an orphaned
monitor session also queues a monitor-failure notification. No read whitelist
is applied, including for snapshots created by the test script.

This is an interactive logon monitor, not a boot-time service. There is no coverage
before logon or while stopped, and a stale heartbeat is not healthy even if it says
`Running`. Upgrades and uninstall request orderly shutdown, disable/stop the task
and recover its named ETW session only after acquiring the monitor mutex and
validating the session GUID. Unexpected task failures are eligible for restart.
A forcibly killed process cannot notify on its own; the recovery alert depends
on the monitor restarting and detecting its orphaned trace session. These
notifications are not an independent watchdog, and a process or desktop failure
can prevent delivery. A second interactive user cannot run another instance of
the same machine-wide session.

### Testing the installed read monitor

From elevated 64-bit Windows PowerShell in the repository:

```powershell
.\Monitor-ShadowCopyReads.ps1 -SelfTest
.\Install.ps1
.\test\Test-ShadowCopyReadCollector.ps1 -Volume C:\ -VerifyInstalledMonitor
```

The self-test simulates correlation resets and verifies that they are logged
without queuing alerts, while read and monitor-failure notifications still
queue their separate sound and popup. It does not create a snapshot, start
tracing or display the simulated alerts. To preview the actual failure
notification without affecting the monitor, run
`.\Monitor-ShadowCopyReads.ps1 -FailureNotification`; the message is a test
preview when invoked this way, not an indication of a failure.

As above, use a test volume with sufficient shadow storage; the test creates and
deletes its own real snapshot. It verifies the standalone collector's negative
and positive controls and checks the installed read monitor's matching logged
completed bytes and its matching consolidated alert batch. Confirm the audible alert and popup
yourself. The test snapshot's creation alert alone is whitelisted.

Check the monitor heartbeat at any time:

```powershell
Get-Content "$env:LOCALAPPDATA\ParanoidPlus\State\ShadowCopyRead.status"
```

See [the collector documentation](Etw/README.md) for attribution and
coverage limitations. This detects observed completed kernel reads, not unique
file bytes, raw-sector imaging, network transmission or proof of exfiltration.
Cached I/O, aliases, missed name events, already-open handles, unverified process
identity, memory mapped access, raw devices and trace loss may limit detection.
Device numbers can be reused; they are not persistent snapshot GUIDs.

## Verify the scheduled tasks

```powershell
Get-ScheduledTask |
    Where-Object {
        $_.TaskName -in 'Remote Logon Alert','Service Install Logger','Shadow Copy Alert','Shadow Copy Read Monitor'
    } |
    Select-Object TaskName,TaskPath,State
```

The expected Task Scheduler entries are:

```text
Remote Logon Alert
Service Install Logger
Shadow Copy Alert
Shadow Copy Read Monitor
```

There is no `Check-RemoteLogon`, `Check-ServiceCreation`, or `Check-ShadowCopies` task.

## Uninstall

Run from an elevated PowerShell session:

```powershell
.\Uninstall.ps1
```

The current uninstaller stops the read monitor and its dedicated trace session, removes all four scheduled tasks, but intentionally leaves the installed scripts, logs, user `PATH` entry, execution-policy setting, and application-generated auditing policy intact.

## Security model and limitations

ParanoidPlus is a visibility tool, not an antivirus or endpoint-detection product.

It can tell you about the Windows events it watches; it cannot prove that a machine is uncompromised. In particular:

- malware already executing in an existing user session does not necessarily require a new Type 3 or Type 10 logon;
- software can persist through mechanisms other than service installation;
- Windows auditing must actually record an event for an event-driven monitor to see it;
- remote-logon and shadow-copy logging require the interactive user's event-triggered task to run before the corresponding Windows Security records expire;
- shadow copy creation monitoring detects only Event 8222, not all imaging or data access activity;
- heuristic service classification can produce both false positives and false negatives.

Use the alerts as evidence to investigate, not as a substitute for normal endpoint security, backups, patching, and account protection.

## Files

```text
Alert-RemoteLogon.ps1
Alert-ShadowCopy.ps1
Check-RemoteLogons.ps1
Check-ShadowCopies.ps1
Install.ps1
Log-ServiceInstall.ps1
Monitor-ShadowCopyReads.ps1
Stop-ShadowCopyReadMonitor.ps1
ServiceWhitelist.txt
Uninstall.ps1
README.md
test\Test-RemoteLogonAlert.ps1
test\Test-ServiceInstallAlert.ps1
test\Test-ShadowCopyAlert.ps1
test\Test-ShadowCopyReadCollector.ps1
Etw\ShadowCopyEtw.cs
Etw\ShadowCopyReadMonitor.cs
Etw\Test-KernelFileSchema.ps1
Etw\Watch-ShadowCopyReads.ps1
```
