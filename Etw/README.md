# VSS read collector (ETW)

This directory contains the real-time ETW collector for ParanoidPlus v1.5, including the persistent monitor and a standalone diagnostic launcher. The standalone launcher is not installed and does not add a scheduled task or produce read alerts. Its shared decoder and schema check are also used by the installed persistent monitor in v1.5. The existing Event 8222 creation monitor remains independent.

## Requirements

64-bit Windows (tested schemas are those exposed by the manifest-based `Microsoft-Windows-Kernel-File` provider on the target Windows 11 system), and elevated 64-bit Windows PowerShell 5.1. The C# component is compiled in memory with `Add-Type`; no NuGet packages, separate compiler installation, kernel driver or raw ETL file are required. The collector self-test and controlled read test have passed on the target Windows system; the one-shot creation-alert whitelist has also passed a live test. The installed monitor has passed the controlled read and automatic-restart tests, including a repeated snapshot read after unexpected process termination.

Run the following commands from the repository root in an elevated PowerShell console. The script loads a C# type into the process; use a fresh PowerShell process after changing the C# source.

### Self-test (no snapshot or trace session)

```powershell
.\Etw\Watch-ShadowCopyReads.ps1 -SelfTest
```

Expected: `SCHEMA PASS` and `SELF-TEST PASS`. The launcher checks field order and types against the local provider manifest before opening a session (or running the self-test); a mismatch stops it before tracing. Tests cover known versioned payloads, truncation, path boundaries, positive and negative correlations, short reads, failed/empty completions, close/reuse and loss invalidation. The self-test checks the expected interop structure sizes on the current process; it is not a substitute for the live native API test.

### Real-time controlled test

```powershell
.\test\Test-ShadowCopyReadCollector.ps1 -Volume C:\
```

Use an expendable NTFS volume where possible. This creates a real snapshot; insufficient shadow storage may cause Windows to retire older copies. The test creates a new 64 KiB marker, snapshots the specified volume, starts a fresh collector process for 25 seconds, and performs a negative (live file) control followed by a positive (snapshot file) control. The positive control requests a larger buffer than the file contains to exercise short reads. The test checks for matching snapshot device, successful positive-byte I/O completion, the expected reader PID, verified issuing-thread ownership, a PowerShell process basename and no reported coverage degradation or unmatched/invalid target requests. Windows may issue read-ahead and separate I/O, so the script reports completed totals and notes totals above the file size. Inspect `Requested` versus `Actual` in the report; the filesystem need not preserve the application-level request size in a kernel event.

The test removes only the snapshot it created and its marker file in `finally`. If the updated creation monitor is installed (run `.\Install.ps1` from the repository checkout), the test registers a one-shot whitelist token for only its returned snapshot GUID, expiring after five minutes. The creation event remains in `ShadowCopy.log` with `Whitelisted: Yes` and the exact test snapshot GUID; only its sound and popup are suppressed. Other events in the same batch still alert normally. The monitor waits at most ten seconds for test registration; an unknown schema, timeout, missing or expired token causes the normal alert. Do not whitelist the WMI broker or any other process. The standalone test still works if ParanoidPlus is not installed. The brief collector stdout/stderr are stored in a unique temporary directory for the test and removed after the child exits. No trace or unrelated filenames/command lines are saved. Standard errors can contain local paths; redact any sensitive paths if sharing diagnostics. If the collector cannot stop, the test leaves its output available and prints a warning instead of forcibly terminating the process or another tracing session.

To also verify the installed persistent monitor's log and queued audible/popup
notifications, use `-VerifyInstalledMonitor` with the same controlled test after
installing the current version. The test matches the reader to an
`ALERT-MEMBER` record and verifies a single queued sound and popup for that batch. The test continues to use a separate standalone collector session. To test
the production assembly, alert suppression, two-second consolidation
window and silent reset/monitor-failure notification policy without tracing, run
`.\Monitor-ShadowCopyReads.ps1 -SelfTest` from a fresh elevated PowerShell host.

## Manual observation

```powershell
.\Etw\Watch-ShadowCopyReads.ps1 -DurationSeconds 60
```

When `READY` appears, the collector runs until the specified duration (1–600 seconds) expires. `-MarkerName` optionally limits results to one exact test filename in a snapshot. `READ` lines are interval deltas, not lifetime totals; they contain the device identifier, PID, event-header PID, attribution source, process creation time, executable basename, first issuing TID, I/O count, requested bytes, completed bytes, success status and first request timestamp. They omit filenames, full executable paths, kernel pointers, file contents and command lines. `SUMMARY` reports counts and coverage diagnostics. A correlation-reset `WARNING` means coverage has degraded; absence of a read report is not evidence of absence of snapshot access. In the persistent monitor, these warnings are log-only, even when trace-loss counters increase. They do not trigger sound or popup alerts.

The collector owns a dedicated real-time trace session called `ParanoidPlus-VssEtw-Prototype`. It refuses to replace a pre-existing session. On normal exit it stops only the session it created. If the hosting PowerShell process crashes or is killed, the ETW session could survive it. Check only the named session:

```powershell
logman query ParanoidPlus-VssEtw-Prototype -ets
```

If and only if you have confirmed that the standalone collector process is no longer running and the named session is its orphan, stop it:

```powershell
logman stop ParanoidPlus-VssEtw-Prototype -ets
```

## Correlation and constraints

The collector decodes the observed manifest schemas (IDs 10/11/24 version 0, 12–15 versions 0 and 1), checking the event-header pointer-size flags and bounds before reading payload data. It associates snapshot device paths with open `FileObject` and name `FileKey` identifiers, invalidates them on close/name deletion or reuse, and correlates reads (15) with operation completions (24) using the IRP. It counts only completions with `STATUS_SUCCESS`, positive `ExtraInformation` and a byte count no larger than the request's `IOSize`. Other observed FileIO request starts retire stale pending IRPs. The collector accepts only `HarddiskVolumeShadowCopy` followed by decimal digits in an exact native device path component (including recognized GLOBALROOT prefixes), not unrelated filenames containing the string.

For version 1, the collector attempts to resolve the issuing TID to its owner PID while the thread is still available. It checks the thread and process creation times against the ETW request timestamp to reduce reuse errors. `Attribution=IssuingThread` means the owner process was validated this way; `HeaderContext` means only the event-header PID's process creation time could be validated. `Unresolved*` means identity could not be verified. The version 0 pointer-sized thread field is not treated as a Win32 TID. No query of the completion event's PID is used for attribution.

Pending requests expire after 30 seconds. Maps and aggregates are bounded. The collector polls ETW's `EventsLost` and `RealTimeBuffersLost` counters, reports degradation, and clears mappings, pending IRPs and uncertain interval totals when loss changes, parsing fails or a capacity limit is reached. A reset warning includes `LastReason` and cumulative reset counts for each of the four table limits, unsupported events and trace loss. If an event caused a decoding or processing exception, the warning also includes the last event ID, version and exception type (not its payload or message). Multiple resets between reporting polls are reflected in the cumulative counts. This is a conservative collector, not proof of per-event loss-free or complete attribution.

Limitations and further validation:

- Already-open handles, alias paths, filename events arriving out of order, pointer reuse, unknown schemas, lost events and process/thread exit before lookup can prevent attribution. In particular, a known non-target `FileObject` takes precedence over a positive `FileKey` rather than guessing.
- File I/O events may reflect cached reads, read-ahead, filesystem metadata, memory-mapped activity or kernel/broker operations; raw-volume and memory-mapped access coverage needs separate validation. A zero result is not proof of no access.
- The device number is not a persistent snapshot ID and can be reused; the collector does not track the snapshot GUID lifetime. There is no process start/stop or thread lifecycle event inventory yet.
- Completed kernel read bytes are not unique file bytes, disk-sector bytes, network bytes or proof of exfiltration. The requesting process may be legitimate software.
- Native structure declarations are restricted to a 64-bit Windows host; provider layouts must be verified on the target before relying on the results. The decoder is intentionally fail-closed on unfamiliar layouts.
- During persistent operation: validate long-term CPU/memory usage, loss behavior and recovery; consider native metadata-based schema decoding, process/thread lifetime tracking and snapshot inventory.

Reference: [ETW trace session controller](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-an-event-tracing-session), [real-time consumption](https://learn.microsoft.com/en-us/windows/win32/etw/consuming-events), [operation completion](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend) (classic schema semantics, manifest provider event IDs/layouts are separate).
