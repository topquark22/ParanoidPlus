using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace ParanoidPlus.Experimental {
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
                    if (RemoveOrphan()) sink.Log("RECOVERY Stopped orphaned monitor ETW session.");
                    RunCore(0, "", MonitorSessionName, MonitorSessionGuid, sink.StopRequested,
                        sink.Output, sink.Read, sink.Tick);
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
            Console.WriteLine("MONITOR SELF-TEST PASS: alert episodes, identity separation and reminders.");
        }

        private sealed class MonitorSink {
            private const long LogLimit = 10L * 1024 * 1024;
            private const int Archives = 3;
            private readonly string logPath, statusPath, stopPath;
            private readonly object logGate = new object();
            private readonly Stopwatch clock = Stopwatch.StartNew();
            private readonly AlertEpisodes episodes = new AlertEpisodes();
            private readonly BlockingCollection<string> sounds = new BlockingCollection<string>(32);
            private readonly BlockingCollection<string> popups = new BlockingCollection<string>(32);
            private long lastHeartbeat = -10000, lastHealthAlert = -300000;
            private readonly int pid = Process.GetCurrentProcess().Id;

            [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
            private static extern int MessageBoxW(IntPtr window, string text, string caption, uint type);

            internal MonitorSink(string logDir, string stateDir) {
                Directory.CreateDirectory(logDir);
                Directory.CreateDirectory(stateDir);
                logPath = Path.Combine(logDir, "ShadowCopyRead.log");
                statusPath = Path.Combine(stateDir, "ShadowCopyRead.status");
                stopPath = Path.Combine(stateDir, "ShadowCopyRead.stop");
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
                if (now - lastHeartbeat < 10000) return;
                episodes.Prune(now);
                Status("Running", summary);
                lastHeartbeat = now;
            }

            internal void Output(string line) {
                Log(line);
                if (line.StartsWith("WARNING ", StringComparison.Ordinal)) {
                    long now = clock.ElapsedMilliseconds;
                    if (now - lastHealthAlert >= 300000) {
                        lastHealthAlert = now;
                        Alert("Kind=Coverage", "Shadow-copy read monitoring coverage degraded.\n\n" + line +
                            "\n\nInspect ShadowCopyRead.log and the monitor status.");
                    }
                }
            }

            internal void Read(ReadTotal total, string line) {
                Log(line);
                PendingRead read = total.First;
                Identity identity = read.Identity;
                string key = String.Format(CultureInfo.InvariantCulture, "{0}|{1}|{2}|{3}|{4}",
                    read.Device, identity.Pid, identity.Start, identity.Source, read.HeaderPid);
                if (!episodes.Due(key, clock.ElapsedMilliseconds)) return;
                string label = "Kind=Read Snapshot=" + read.Device + " PID=" + identity.Pid;
                string start = identity.Start == 0 ? "Unknown" : DateTime.FromFileTimeUtc(identity.Start).ToString("o", CultureInfo.InvariantCulture);
                string message = String.Format(CultureInfo.InvariantCulture,
                    "Completed volume shadow copy read detected.\n\nUTC: {0}\nSnapshot: {1}\nPID: {2}\nImage: {3}\nProcess start (UTC): {4}\nAttribution: {5}\nReads: {6}\nRequested bytes: {7}\nCompleted bytes: {8}\n\nThis is kernel I/O, not proof of data transfer.",
                    DateTime.FromFileTimeUtc(read.Time).ToString("o", CultureInfo.InvariantCulture),
                    read.Device, identity.Pid, identity.Image, start, identity.Source,
                    total.Count, total.Requested, total.Actual);
                Alert(label, message);
            }

            private void Alert(string label, string message) {
                bool soundQueued = sounds.TryAdd(label);
                bool popupQueued = popups.TryAdd(message);
                Log("ALERT " + label + " SoundQueued=" + soundQueued + " PopupQueued=" + popupQueued);
                if (!soundQueued || !popupQueued) Log("WARNING Alert queue full; notification dropped. " + label);
            }

            private void Deliver(BlockingCollection<string> queue, bool popup) {
                foreach (string item in queue.GetConsumingEnumerable()) {
                    try {
                        if (popup) {
                            if (MessageBoxW(IntPtr.Zero, item, "ParanoidPlus - Shadow Copy Read", 0x00050030) == 0)
                                throw new InvalidOperationException("MessageBoxW failed: " + Marshal.GetLastWin32Error());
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

            internal void Finish() {
                sounds.CompleteAdding();
                popups.CompleteAdding();
                // Never wait for the user to dismiss a dialog when stopping.
            }
        }
    }
}
