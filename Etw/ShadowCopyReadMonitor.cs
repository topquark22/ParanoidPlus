using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace ParanoidPlus.Etw {
    public static partial class ShadowCopyEtw {
        public const string MonitorSessionName = "ParanoidPlus-VssEtw-Monitor";
        private static readonly Guid MonitorSessionGuid = new Guid("6a2dc651-e998-4a7b-8928-d0dccf2863e2");
        private const string MonitorMutex = @"Global\ParanoidPlus-VssEtw-Monitor";

        private static void WithMonitorLock(Action action) {
            using (Mutex mutex = new Mutex(false, MonitorMutex)) {
                bool acquired = false;
                try {
                    try { acquired = mutex.WaitOne(5000); }
                    catch (AbandonedMutexException) { acquired = true; }
                    if (!acquired) throw new InvalidOperationException("Another ParanoidPlus read monitor is running.");
                    action();
                }
                finally { if (acquired) mutex.ReleaseMutex(); }
            }
        }

        // Call only while holding the monitor mutex. Never stop another named
        // session, or a session whose GUID does not match our dedicated GUID.
        private static bool RemoveOrphan() {
            Native.TraceProperties properties;
            uint result = Native.Control(0, MonitorSessionName, Native.Query, out properties);
            if (result == 4201) return false; // ERROR_WMI_INSTANCE_NOT_FOUND
            Check(result, "Query persistent ETW session");
            if (properties.Wnode.Guid != MonitorSessionGuid)
                throw new InvalidOperationException("ETW monitor name is occupied by an unrecognized session; refusing to stop it.");
            ulong handle = properties.Wnode.HistoricalContext;
            if (handle == 0 || handle == Native.InvalidTrace)
                throw new InvalidOperationException("No valid handle returned for the verified monitor session.");
            result = Native.Control(handle, Native.Stop, out properties);
            if (result == 4201) return false;
            Check(result, "Stop orphaned monitor session");
            return true;
        }

        public static void StopOrphanedMonitorSession() {
            Native.CheckLayout();
            WithMonitorLock(delegate { RemoveOrphan(); });
        }

        public static void RunPersistent(string logDir, string stateDir) {
            Native.CheckLayout();
            WithMonitorLock(delegate {
                MonitorSink sink = new MonitorSink(logDir, stateDir);
                try {
                    sink.Status("Starting", "");
                    if (RemoveOrphan()) {
                        sink.Log("RECOVERY Stopped orphaned monitor ETW session.");
                        sink.MonitorFailure("The previous monitoring session was interrupted. An orphaned ETW session was removed and monitoring is restarting.");
                    }
                    RunCore(0, "", MonitorSessionName, MonitorSessionGuid, sink.StopRequested,
                        sink.Output, sink.Read, sink.Tick);
                    sink.FlushReadAlerts();
                    sink.Status("Stopped", "");
                    sink.Log("STOP Monitor stopped.");
                }
                catch (Exception ex) {
                    sink.Status("Faulted", "");
                    sink.Log("ERROR " + ex.Message);
                    throw;
                }
                finally { sink.Finish(); }
            });
        }

        // An episode is keyed by the device and identity used by the correlator,
        // not just a PID. Log every report; alert on a new episode and periodically
        // during sustained activity. Unknown identities still alert.
        private sealed class AlertEpisodes {
            private sealed class Episode {
                internal long Seen, Alerted;
            }
            private readonly Dictionary<string, Episode> episodes = new Dictionary<string, Episode>();
            internal bool Due(string key, long now) {
                Episode episode;
                if (!episodes.TryGetValue(key, out episode)) {
                    if (episodes.Count >= 4096) {
                        Prune(now);
                        if (episodes.Count >= 4096) episodes.Clear(); // favor alerting over suppression
                    }
                    episodes[key] = new Episode { Seen = now, Alerted = now };
                    return true;
                }
                bool due = now - episode.Seen >= 30000 || now - episode.Alerted >= 300000;
                episode.Seen = now;
                if (due) episode.Alerted = now;
                return due;
            }
            internal void Prune(long now) {
                List<string> expired = new List<string>();
                foreach (KeyValuePair<string, Episode> entry in episodes)
                    if (now - entry.Value.Seen >= 30000) expired.Add(entry.Key);
                foreach (string key in expired) episodes.Remove(key);
            }
        }

        // Fixed window measured from the first alert-worthy report. The log
        // is independent of this batch; its totals are only notification summaries.
        private sealed class ReadAlertBatch {
            internal const long WindowMs = 2000;
            internal const int GroupLimit = 128;
            internal readonly long Opened;
            internal readonly List<ReadTotal> Groups = new List<ReadTotal>();
            private readonly Dictionary<string, ReadTotal> byKey = new Dictionary<string, ReadTotal>();
            internal ulong Reports, Reads, Requested, Actual, OmittedReports;
            internal long FirstReadTime;

            internal ReadAlertBatch(long now) { Opened = now; }
            internal bool Due(long now) { return now - Opened >= WindowMs; }

            internal void Add(string key, ReadTotal total) {
                Reports++;
                Reads += total.Count;
                Requested += total.Requested;
                Actual += total.Actual;
                if (FirstReadTime == 0 || total.First.Time < FirstReadTime)
                    FirstReadTime = total.First.Time;

                ReadTotal group;
                if (!byKey.TryGetValue(key, out group)) {
                    if (Groups.Count >= GroupLimit) {
                        OmittedReports++;
                        return;
                    }
                    group = new ReadTotal { First = total.First };
                    byKey.Add(key, group);
                    Groups.Add(group);
                }
                else if (total.First.Time < group.First.Time) group.First = total.First;
                group.Count += total.Count;
                group.Requested += total.Requested;
                group.Actual += total.Actual;
            }
        }

        private sealed class ReadAlerts {
            private readonly AlertEpisodes episodes = new AlertEpisodes();
            private ReadAlertBatch pending;

            internal void Accept(ReadTotal total, long now, Action<ReadAlertBatch> deliver) {
                Flush(now, false, deliver);
                PendingRead read = total.First;
                Identity identity = read.Identity;
                string key = String.Format(CultureInfo.InvariantCulture, "{0}|{1}|{2}|{3}|{4}",
                    read.Device, identity.Pid, identity.Start, identity.Source, read.HeaderPid);
                bool due = episodes.Due(key, now);
                if (pending == null && due) pending = new ReadAlertBatch(now);
                // Include other reads during an open alert window, even if their
                // own episode would not have warranted another notification.
                if (pending != null) pending.Add(key, total);
            }

            internal void Flush(long now, bool force, Action<ReadAlertBatch> deliver) {
                if (pending == null || (!force && !pending.Due(now))) return;
                ReadAlertBatch batch = pending;
                pending = null;
                deliver(batch);
            }

            internal void Prune(long now) { episodes.Prune(now); }
        }

        private static ReadTotal AlertTestRead(string device, uint pid, ulong bytes) {
            return new ReadTotal {
                First = new PendingRead {
                    Device = device, Time = DateTime.UtcNow.ToFileTimeUtc(), HeaderPid = pid,
                    Identity = new Identity { Pid = pid, Start = 0, Source = "IssuingThread", Image = "test.exe" }
                },
                Count = 1, Requested = bytes, Actual = bytes
            };
        }

        public static void MonitorSelfTest() {
            SelfTest();
            AlertEpisodes episodes = new AlertEpisodes();
            Assert(episodes.Due("device|pid|start", 0), "first read alerts");
            Assert(!episodes.Due("device|pid|start", 1000), "burst suppression");
            Assert(episodes.Due("device|pid|newstart", 1000), "PID reuse alerts");
            Assert(episodes.Due("otherdevice|pid|start", 1000), "other snapshot alerts");
            Assert(episodes.Due("device|pid|start", 31000), "idle episode alerts");
            for (long t = 32000; t < 331000; t += 1000)
                Assert(!episodes.Due("device|pid|start", t), "continuous suppression");
            Assert(episodes.Due("device|pid|start", 331000), "continuous reminder");
            episodes.Prune(361000);
            Assert(episodes.Due("device|pid|start", 361001), "expired episode alerts");
            ReadAlerts readAlerts = new ReadAlerts();
            List<ReadAlertBatch> batches = new List<ReadAlertBatch>();
            Action<ReadAlertBatch> deliver = delegate(ReadAlertBatch batch) { batches.Add(batch); };
            ReadTotal first = AlertTestRead("HarddiskVolumeShadowCopy1", 100, 10);
            ReadTotal second = AlertTestRead("HarddiskVolumeShadowCopy2", 200, 20);
            readAlerts.Accept(first, 0, deliver);
            readAlerts.Accept(second, 1000, deliver);
            readAlerts.Accept(first, 1500, deliver);
            readAlerts.Flush(1999, false, deliver);
            Assert(batches.Count == 0, "no alert before fixed window closes");
            readAlerts.Flush(2000, false, deliver);
            Assert(batches.Count == 1 && batches[0].Groups.Count == 2 && batches[0].Reports == 3 &&
                batches[0].Reads == 3 && batches[0].Requested == 40 && batches[0].Actual == 40 &&
                batches[0].Groups[0].Actual == 20 && first.Actual == 10, "coalesced identities, repeated reads and totals");
            readAlerts.Accept(first, 2001, deliver);
            readAlerts.Flush(4001, false, deliver);
            Assert(batches.Count == 1, "same episode does not open another window");
            readAlerts.Accept(AlertTestRead("HarddiskVolumeShadowCopy3", 300, 30), 4002, deliver);
            readAlerts.Accept(first, 4003, deliver);
            readAlerts.Accept(AlertTestRead("HarddiskVolumeShadowCopy4", 400, 40), 6002, deliver);
            Assert(batches.Count == 2 && batches[1].Groups.Count == 2 && batches[1].Actual == 40,
                "deadline closes previous batch; active read included");
            readAlerts.Flush(6002, true, deliver);
            readAlerts.Flush(6002, true, deliver);
            Assert(batches.Count == 3 && batches[2].Groups.Count == 1 && batches[2].Actual == 40,
                "next window and shutdown flush exactly once");

            ReadAlertBatch bounded = new ReadAlertBatch(0);
            for (int i = 0; i < ReadAlertBatch.GroupLimit + 2; i++)
                bounded.Add(i.ToString(CultureInfo.InvariantCulture), first);
            Assert(bounded.Groups.Count == ReadAlertBatch.GroupLimit && bounded.OmittedReports == 2 &&
                bounded.Reports == (ulong)ReadAlertBatch.GroupLimit + 2 &&
                bounded.Actual == ((ulong)ReadAlertBatch.GroupLimit + 2) * first.Actual,
                "alert cap preserves total counts and bytes");
            MonitorSink.TestNotificationPolicy();
            Console.WriteLine("MONITOR SELF-TEST PASS: alert episodes, identity separation, reminders, fixed-window consolidation and notification policy.");
        }

        private sealed class MonitorSink {
            private const long LogLimit = 10L * 1024 * 1024;
            private const int Archives = 3;
            private readonly string logPath, statusPath, stopPath;
            private readonly object logGate = new object();
            private readonly Stopwatch clock = Stopwatch.StartNew();
            private readonly ReadAlerts readAlerts = new ReadAlerts();
            private sealed class Notification {
                internal string Message;
                internal bool Failure;
            }
            private readonly BlockingCollection<Notification> sounds = new BlockingCollection<Notification>(32);
            private readonly BlockingCollection<Notification> popups = new BlockingCollection<Notification>(32);
            private long lastHeartbeat = -10000;
            private readonly int pid = Process.GetCurrentProcess().Id;

            [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
            private static extern int MessageBoxW(IntPtr window, string text, string caption, uint type);

            internal MonitorSink(string logDir, string stateDir, bool startWorkers = true) {
                Directory.CreateDirectory(logDir);
                Directory.CreateDirectory(stateDir);
                logPath = Path.Combine(logDir, "ShadowCopyRead.log");
                statusPath = Path.Combine(stateDir, "ShadowCopyRead.status");
                stopPath = Path.Combine(stateDir, "ShadowCopyRead.stop");
                if (!startWorkers) return; // self-test: exercise the real queues without showing dialogs
                Thread sound = new Thread(delegate() { Deliver(sounds, false); });
                Thread popup = new Thread(delegate() { Deliver(popups, true); });
                sound.IsBackground = true;
                popup.IsBackground = true;
                sound.Start();
                popup.Start();
            }

            private static string Utc() {
                return DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
            }

            internal void Log(string line) {
                lock (logGate) {
                    if (File.Exists(logPath) && new FileInfo(logPath).Length >= LogLimit) {
                        for (int n = Archives; n >= 1; n--) {
                            string dest = logPath + "." + n;
                            string source = n == 1 ? logPath : logPath + "." + (n - 1);
                            if (File.Exists(dest)) File.Delete(dest);
                            if (File.Exists(source)) File.Move(source, dest);
                        }
                    }
                    using (FileStream file = new FileStream(logPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
                    using (StreamWriter writer = new StreamWriter(file, new UTF8Encoding(false))) {
                        writer.WriteLine(Utc() + " " + line.Replace("\r", " ").Replace("\n", " "));
                    }
                }
            }

            internal void Status(string state, string summary) {
                string content = "State=" + state + "\r\nUpdatedUtc=" + Utc() + "\r\nPID=" + pid +
                    "\r\nSession=" + MonitorSessionName + "\r\n" + summary + "\r\n";
                // Readers may briefly observe an incomplete status during a heartbeat.
                using (FileStream file = new FileStream(statusPath, FileMode.Create, FileAccess.Write, FileShare.ReadWrite))
                using (StreamWriter writer = new StreamWriter(file, new UTF8Encoding(false))) {
                    writer.Write(content);
                }
            }

            internal bool StopRequested() { return File.Exists(stopPath); }
            internal void Tick(string summary) {
                long now = clock.ElapsedMilliseconds;
                readAlerts.Flush(now, false, DeliverReadAlert);
                if (now - lastHeartbeat < 10000) return;
                readAlerts.Prune(now);
                Status("Running", summary);
                lastHeartbeat = now;
            }

            internal void Output(string line) {
                // Correlation resets (including ETW loss) are diagnostic only.
                // Fatal collector errors propagate to the host's failure handler.
                Log(line);
            }

            internal void MonitorFailure(string message) {
                Alert("Kind=MonitorFailure", message + "\n\nInspect ShadowCopyRead.log and the monitor status.", true);
            }

            internal void Read(ReadTotal total, string line) {
                // Write every original READ line before making any alert decision.
                Log(line);
                readAlerts.Accept(total, clock.ElapsedMilliseconds, DeliverReadAlert);
            }

            internal void FlushReadAlerts() {
                readAlerts.Flush(clock.ElapsedMilliseconds, true, DeliverReadAlert);
            }

            private void DeliverReadAlert(ReadAlertBatch batch) {
                const int PopupGroupLimit = 8;
                string id = Guid.NewGuid().ToString("D");
                string label = String.Format(CultureInfo.InvariantCulture,
                    "Kind=Read Batch={0} Groups={1} Reports={2} Reads={3} Requested={4} Actual={5} OmittedReports={6}",
                    id, batch.Groups.Count, batch.Reports, batch.Reads, batch.Requested, batch.Actual, batch.OmittedReports);
                StringBuilder message = new StringBuilder();
                message.AppendFormat(CultureInfo.InvariantCulture,
                    "Completed volume shadow copy reads detected.\n\nFirst read (UTC): {0}\nReports: {1}   Reads: {2}\nRequested bytes: {3}   Completed bytes: {4}\n",
                    DateTime.FromFileTimeUtc(batch.FirstReadTime).ToString("o", CultureInfo.InvariantCulture),
                    batch.Reports, batch.Reads, batch.Requested, batch.Actual);
                for (int i = 0; i < batch.Groups.Count && i < PopupGroupLimit; i++) {
                    ReadTotal group = batch.Groups[i];
                    PendingRead read = group.First;
                    Identity identity = read.Identity;
                    string start = identity.Start == 0 ? "Unknown" : DateTime.FromFileTimeUtc(identity.Start).ToString("o", CultureInfo.InvariantCulture);
                    message.AppendFormat(CultureInfo.InvariantCulture,
                        "\n{0} | PID {1} | {2}\nAttribution: {3} (header PID {4}) | Start UTC: {5}\nReads: {6} | Requested: {7} | Completed: {8} bytes\n",
                        read.Device, identity.Pid, identity.Image, identity.Source, read.HeaderPid, start,
                        group.Count, group.Requested, group.Actual);
                }
                if (batch.Groups.Count > PopupGroupLimit)
                    message.AppendFormat(CultureInfo.InvariantCulture, "\n{0} additional groups are listed in the alert log.", batch.Groups.Count - PopupGroupLimit);
                if (batch.OmittedReports != 0)
                    message.AppendFormat(CultureInfo.InvariantCulture, "\n{0} additional reports exceeded the alert group limit; see the original READ records.", batch.OmittedReports);
                message.Append("\n\nThis is kernel I/O, not proof of data transfer.");

                // One queue operation per modality and batch, never per member.
                Alert(label, message.ToString());
                foreach (ReadTotal group in batch.Groups) {
                    PendingRead read = group.First;
                    Identity identity = read.Identity;
                    string start = identity.Start == 0 ? "Unknown" : DateTime.FromFileTimeUtc(identity.Start).ToString("o", CultureInfo.InvariantCulture);
                    Log(String.Format(CultureInfo.InvariantCulture,
                        "ALERT-MEMBER Batch={0} Snapshot={1} PID={2} HeaderPID={3} Attribution={4} ProcessStartUtc={5} Image={6} Reads={7} Requested={8} Actual={9}",
                        id, read.Device, identity.Pid, read.HeaderPid, identity.Source, start, identity.Image,
                        group.Count, group.Requested, group.Actual));
                }
            }

            private void Alert(string label, string message, bool failure = false) {
                Notification notice = new Notification { Message = message, Failure = failure };
                bool soundQueued = sounds.TryAdd(notice);
                bool popupQueued = popups.TryAdd(notice);
                Log("ALERT " + label + " SoundQueued=" + soundQueued + " PopupQueued=" + popupQueued);
                if (!soundQueued || !popupQueued) Log("WARNING Alert queue full; notification dropped. " + label);
            }

            private void Deliver(BlockingCollection<Notification> queue, bool popup) {
                foreach (Notification item in queue.GetConsumingEnumerable()) {
                    try {
                        if (popup) {
                            string title = item.Failure ? "ParanoidPlus - Monitor Failure" : "ParanoidPlus - Shadow Copy Read";
                            if (MessageBoxW(IntPtr.Zero, item.Message, title, 0x00050030) == 0)
                                throw new InvalidOperationException("MessageBoxW failed: " + Marshal.GetLastWin32Error());
                        }
                        else if (item.Failure) {
                            Console.Beep(700, 350);
                            Console.Beep(700, 350);
                        }
                        else {
                            Console.Beep(1200, 250);
                            Console.Beep(700, 250);
                            Console.Beep(1200, 250);
                        }
                    }
                    catch (Exception ex) {
                        try { Log("WARNING " + (popup ? "Popup" : "Sound") + " failed: " + ex.Message); }
                        catch (Exception) { /* A failing disk must not kill the alert worker. */ }
                    }
                }
            }

            internal static void TestNotificationPolicy() {
                string dir = Path.Combine(Path.GetTempPath(), "ParanoidPlus-monitor-test-" + Guid.NewGuid().ToString("N"));
                MonitorSink sink = new MonitorSink(dir, dir, false);
                try {
                    const string reset = "WARNING Correlation reset; coverage degraded. LastReason=FileObjectLimit";
                    const string lost = "WARNING Correlation reset; coverage degraded. LastReason=TraceLoss";
                    sink.Output(reset);
                    sink.Output(lost);
                    Assert(sink.sounds.Count == 0 && sink.popups.Count == 0, "resets and trace loss are silent");
                    sink.Read(AlertTestRead("HarddiskVolumeShadowCopy1", 100, 10), "READ synthetic test report");
                    sink.FlushReadAlerts();
                    Notification sound, popup;
                    Assert(sink.sounds.TryTake(out sound) && !sound.Failure &&
                        sink.popups.TryTake(out popup) && !popup.Failure, "read still queues sound and popup");
                    sink.MonitorFailure("Synthetic monitor failure");
                    Assert(sink.sounds.TryTake(out sound) && sound.Failure &&
                        sink.popups.TryTake(out popup) && popup.Failure, "failure queues distinct sound and popup");
                    string log = File.ReadAllText(sink.logPath);
                    Assert(log.Contains(reset) && log.Contains(lost) && log.Contains("READ synthetic test report") &&
                        log.Contains("ALERT Kind=Read") && log.Contains("ALERT Kind=MonitorFailure") &&
                        !log.Contains("ALERT Kind=Coverage"), "diagnostics and READ records retained independently of alerts");
                }
                finally {
                    sink.Finish();
                    Directory.Delete(dir, true);
                }
            }

            internal void Finish() {
                sounds.CompleteAdding();
                popups.CompleteAdding();
                // Never wait for the user to dismiss a dialog when stopping.
            }
        }
    }
}
