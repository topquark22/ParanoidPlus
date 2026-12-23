using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace ParanoidPlus.Etw {
    // Shared standalone and persistent collector. No raw events or file names are saved.
    public static partial class ShadowCopyEtw {
        public const string SessionName = "ParanoidPlus-VssEtw-Prototype";
        private static readonly Guid FileProvider = new Guid("EDD08927-9CC4-4E65-B970-C2560FB5C289");
        private static readonly long MaxFileTime = DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc).ToFileTimeUtc();

        // The named real-time session uses the manifest-based Kernel-File provider,
        // not the classic NT Kernel Logger FileIo opcodes. Only a 64-bit host is supported.
        private static class Native {
            internal const uint Query = 0, Stop = 1;
            internal const ulong InvalidTrace = UInt64.MaxValue;

            [StructLayout(LayoutKind.Sequential)]
            internal struct WnodeHeader {
                internal uint BufferSize, ProviderId;
                internal ulong HistoricalContext;
                internal long TimeStamp;
                internal Guid Guid;
                internal uint ClientContext, Flags;
            }

            [StructLayout(LayoutKind.Sequential)]
            internal struct TraceProperties {
                internal WnodeHeader Wnode;
                internal uint BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize;
                internal uint LogFileMode, FlushTimer, EnableFlags;
                internal int AgeLimit;
                internal uint NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten;
                internal uint LogBuffersLost, RealTimeBuffersLost;
                internal IntPtr LoggerThreadId;
                internal uint LogFileNameOffset, LoggerNameOffset;
            }

            // EVENT_TRACE_LOGFILEW on Win64. The unused embedded EVENT_TRACE (88
            // bytes) and TRACE_LOGFILE_HEADER (280 bytes) are reserved here, rather
            // than marshaling fields we never interpret. The native API writes them.
            [StructLayout(LayoutKind.Explicit, Size = 448)]
            internal struct TraceLogfile {
                [FieldOffset(8)] internal IntPtr LoggerName;
                [FieldOffset(28)] internal uint ProcessTraceMode;
                [FieldOffset(424)] internal IntPtr EventRecordCallback;
            }

            // EVENT_RECORD on Win64; offsets include the 80-byte EVENT_HEADER and
            // four-byte ETW_BUFFER_CONTEXT. Header flags describe PAYLOAD pointer size.
            [StructLayout(LayoutKind.Explicit, Size = 112)]
            internal struct EventRecord {
                [FieldOffset(4)] internal ushort HeaderFlags;
                [FieldOffset(8)] internal uint ThreadId;
                [FieldOffset(12)] internal uint ProcessId;
                [FieldOffset(16)] internal long TimeStamp;
                [FieldOffset(24)] internal Guid ProviderId;
                [FieldOffset(40)] internal ushort Id;
                [FieldOffset(42)] internal byte Version;
                [FieldOffset(86)] internal ushort UserDataLength;
                [FieldOffset(96)] internal IntPtr UserData;
            }

            [UnmanagedFunctionPointer(CallingConvention.Winapi)]
            internal delegate void RecordCallback(IntPtr record);

            [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
            internal static extern uint StartTraceW(out ulong handle, string name, IntPtr properties);
            [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
            internal static extern uint ControlTraceW(ulong handle, string name, IntPtr properties, uint control);
            [DllImport("advapi32.dll", ExactSpelling = true)]
            internal static extern uint EnableTraceEx2(ulong handle, ref Guid provider, uint control,
                byte level, ulong anyKeyword, ulong allKeyword, uint timeout, IntPtr parameters);
            [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
            internal static extern ulong OpenTraceW(ref TraceLogfile logfile);
            [DllImport("advapi32.dll", ExactSpelling = true)]
            internal static extern uint ProcessTrace([In] ulong[] handles, uint count, IntPtr start, IntPtr end);
            [DllImport("advapi32.dll", ExactSpelling = true)]
            internal static extern uint CloseTrace(ulong handle);

            [DllImport("kernel32.dll", ExactSpelling = true)]
            internal static extern IntPtr OpenThread(uint access, bool inherit, uint id);
            [DllImport("kernel32.dll", ExactSpelling = true)]
            internal static extern uint GetProcessIdOfThread(IntPtr thread);
            [DllImport("kernel32.dll", ExactSpelling = true)]
            internal static extern bool GetThreadTimes(IntPtr thread, out long created, out long exited,
                out long kernel, out long user);
            [DllImport("kernel32.dll", ExactSpelling = true)]
            internal static extern IntPtr OpenProcess(uint access, bool inherit, uint id);
            [DllImport("kernel32.dll", ExactSpelling = true)]
            internal static extern bool GetProcessTimes(IntPtr process, out long created, out long exited,
                out long kernel, out long user);
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
            internal static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags,
                StringBuilder name, ref uint length);
            [DllImport("kernel32.dll", ExactSpelling = true)]
            internal static extern bool CloseHandle(IntPtr handle);

            internal static void CheckLayout() {
                if (IntPtr.Size != 8 || Marshal.SizeOf(typeof(WnodeHeader)) != 48 ||
                    Marshal.SizeOf(typeof(TraceProperties)) != 120 ||
                    Marshal.OffsetOf(typeof(TraceProperties), "LoggerThreadId").ToInt32() != 104 ||
                    Marshal.SizeOf(typeof(TraceLogfile)) != 448 || Marshal.SizeOf(typeof(EventRecord)) != 112) {
                    throw new PlatformNotSupportedException("Expected Windows 64-bit ETW layouts.");
                }
            }

            internal static IntPtr Properties(Guid sessionGuid) {
                int size = Marshal.SizeOf(typeof(TraceProperties));
                int total = size + 2 * 1025;
                IntPtr memory = Marshal.AllocHGlobal(total);
                try {
                    Marshal.Copy(new byte[total], 0, memory, total);
                    TraceProperties p = new TraceProperties();
                    p.Wnode.BufferSize = (uint)total;
                    p.Wnode.Guid = sessionGuid;
                    p.Wnode.ClientContext = 1; // QPC; ProcessTrace converts timestamps to FILETIME.
                    p.Wnode.Flags = 0x00020000; // WNODE_FLAG_TRACED_GUID
                    p.BufferSize = 64; // KiB per buffer
                    p.MinimumBuffers = 16;
                    p.MaximumBuffers = 128;
                    p.LogFileMode = 0x00000100; // EVENT_TRACE_REAL_TIME_MODE, no file
                    p.FlushTimer = 1;
                    p.LoggerNameOffset = (uint)size;
                    // LogFileNameOffset stays zero; no ETL is created.
                    Marshal.StructureToPtr(p, memory, false);
                    return memory;
                }
                catch {
                    Marshal.FreeHGlobal(memory);
                    throw;
                }
            }

            internal static uint Control(ulong session, uint operation, out TraceProperties properties) {
                return Control(session, null, operation, out properties);
            }

            internal static uint Control(ulong session, string name, uint operation, out TraceProperties properties) {
                IntPtr memory = Properties(Guid.Empty);
                try {
                    uint result = ControlTraceW(session, name, memory, operation);
                    properties = (TraceProperties)Marshal.PtrToStructure(memory, typeof(TraceProperties));
                    return result;
                }
                finally { Marshal.FreeHGlobal(memory); }
            }
        }

        // Kernel-File manifest layouts, versions 0 and 1. Pointers immediately
        // follow the preceding field in the event payload; they are not native structs.
        private struct Payload {
            internal IntPtr Data;
            internal int Length, PointerSize;

            internal void Require(int offset, int count) {
                if (offset < 0 || count < 0 || offset > Length - count || Data == IntPtr.Zero)
                    throw new InvalidDataException("Truncated ETW payload.");
            }
            internal uint U32(int offset) {
                Require(offset, 4);
                return unchecked((uint)Marshal.ReadInt32(Data, offset));
            }
            internal ulong Pointer(int offset) {
                Require(offset, PointerSize);
                return PointerSize == 8 ? unchecked((ulong)Marshal.ReadInt64(Data, offset)) : U32(offset);
            }
            internal string String(int offset) {
                Require(offset, 2);
                for (int n = offset; n <= Length - 2; n += 2) {
                    if (Marshal.ReadInt16(Data, n) == 0)
                        return Marshal.PtrToStringUni(IntPtr.Add(Data, offset), (n - offset) / 2);
                }
                throw new InvalidDataException("Unterminated ETW filename.");
            }
        }

        private struct FileEvent {
            internal ushort Id;
            internal ulong Irp, FileObject, FileKey, Actual;
            internal uint IssuingTid, Requested, Status;
            internal string Path;
        }

        private static FileEvent Decode(ushort id, byte version, Payload payload) {
            int p = payload.PointerSize;
            if ((p != 4 && p != 8) || version > 1 ||
                ((id == 10 || id == 11 || id == 24) && version != 0))
                throw new InvalidDataException("Unsupported Kernel-File event layout.");

            FileEvent e = new FileEvent();
            e.Id = id;
            switch (id) {
                case 10:
                case 11:
                    e.FileKey = payload.Pointer(0);
                    e.Path = payload.String(p);
                    break;
                case 12:
                    e.Irp = payload.Pointer(0);
                    e.FileObject = payload.Pointer(version == 0 ? 2 * p : p);
                    e.Path = payload.String(version == 0 ? 3 * p + 12 : 2 * p + 16);
                    break;
                case 13:
                case 14:
                    e.Irp = payload.Pointer(0);
                    e.FileObject = payload.Pointer(version == 0 ? 2 * p : p);
                    break;
                case 15:
                    e.Irp = payload.Pointer(8);
                    e.FileObject = payload.Pointer(8 + (version == 0 ? 2 * p : p));
                    e.FileKey = payload.Pointer(8 + (version == 0 ? 3 * p : 2 * p));
                    if (version == 1) e.IssuingTid = payload.U32(8 + 3 * p);
                    // v0's ThreadId is pointer-sized; do not assume it is a Win32 TID.
                    e.Requested = payload.U32(version == 0 ? 8 + 4 * p : 12 + 3 * p);
                    break;
                case 24:
                    e.Irp = payload.Pointer(0);
                    e.Actual = payload.Pointer(p);
                    e.Status = payload.U32(2 * p);
                    break;
                default:
                    // Other FileIO request starts in the same keyword stream may
                    // reuse an IRP after a missed completion. Retire any stale read.
                    e.Irp = payload.Pointer(id == 16 ? 8 : 0);
                    break;
            }
            return e;
        }

        private static string SnapshotDevice(string path, string marker) {
            if (String.IsNullOrEmpty(path)) return null;
            const string global = @"\\?\GLOBALROOT";
            const string ntGlobal = @"\??\GLOBALROOT";
            if (path.StartsWith(global, StringComparison.OrdinalIgnoreCase)) path = path.Substring(global.Length);
            else if (path.StartsWith(ntGlobal, StringComparison.OrdinalIgnoreCase)) path = path.Substring(ntGlobal.Length);

            const string prefix = @"\Device\HarddiskVolumeShadowCopy";
            if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return null;
            int end = prefix.Length;
            while (end < path.Length && path[end] >= '0' && path[end] <= '9') end++;
            if (end == prefix.Length || (end < path.Length && path[end] != '\\')) return null;
            if (!String.IsNullOrEmpty(marker) && !path.EndsWith("\\" + marker, StringComparison.OrdinalIgnoreCase))
                return null;
            return "HarddiskVolumeShadowCopy" + path.Substring(prefix.Length, end - prefix.Length);
        }

        private sealed class Identity {
            internal uint Pid;
            internal long Start;
            internal string Image = "Unknown";
            internal string Source = "UnresolvedHeader";
        }

        private static Identity ResolveIdentity(uint headerPid, uint issuingTid, long eventTime) {
            uint pid = headerPid;
            string source = "HeaderContext";
            if (issuingTid != 0) {
                IntPtr thread = Native.OpenThread(0x0800, false, issuingTid); // QUERY_LIMITED_INFORMATION
                if (thread != IntPtr.Zero) {
                    try {
                        long created, exited, kernel, user;
                        if (Native.GetThreadTimes(thread, out created, out exited, out kernel, out user) &&
                            created > 0 && created <= eventTime) {
                            uint owner = Native.GetProcessIdOfThread(thread);
                            if (owner != 0) { pid = owner; source = "IssuingThread"; }
                        }
                    }
                    finally { Native.CloseHandle(thread); }
                }
            }
            Identity identity = new Identity();
            identity.Pid = pid;
            identity.Source = "Unresolved" + source;
            IntPtr process = Native.OpenProcess(0x1000, false, pid); // QUERY_LIMITED_INFORMATION
            if (process == IntPtr.Zero) return identity;
            try {
                long created, exited, kernel, user;
                if (!Native.GetProcessTimes(process, out created, out exited, out kernel, out user) ||
                    created <= 0 || created > eventTime) return identity; // PID reuse or unavailable.
                identity.Start = created;
                identity.Source = source;
                uint size = 1024;
                StringBuilder name = new StringBuilder((int)size);
                if (Native.QueryFullProcessImageNameW(process, 0, name, ref size)) {
                    identity.Image = Path.GetFileName(name.ToString()); // no command line or private path
                }
                return identity;
            }
            finally { Native.CloseHandle(process); }
        }

        private sealed class PendingRead {
            internal string Device;
            internal long Time;
            internal Identity Identity;
            internal uint HeaderPid, IssuingTid, Requested;
        }
        private sealed class ReadTotal {
            internal PendingRead First;
            internal ulong Count, Requested, Actual;
        }

        private enum ResetReason {
            FileObjectLimit, FileKeyLimit, PendingReadLimit, ReadTotalLimit, UnsupportedEvent, TraceLoss, Count
        }

        private sealed class Correlator {
            internal const int Limit = 16384;
            private static readonly long PendingLifetime = TimeSpan.FromSeconds(30).Ticks;
            private readonly string marker;
            private readonly Func<uint, uint, long, Identity> resolve;
            private readonly Dictionary<ulong, string> objects = new Dictionary<ulong, string>();
            private readonly Dictionary<ulong, string> keys = new Dictionary<ulong, string>();
            private readonly Dictionary<ulong, PendingRead> pending = new Dictionary<ulong, PendingRead>();
            private readonly Dictionary<string, ReadTotal> totals = new Dictionary<string, ReadTotal>();
            private readonly object gate = new object();
            private uint eventsLost, buffersLost;
            private ulong events, matched, completed, failedOrEmpty, invalid, abandoned, resets, unsupported;
            private readonly ulong[] resetReasons = new ulong[(int)ResetReason.Count];
            private ResetReason lastResetReason;
            private ushort lastUnsupportedId;
            private byte lastUnsupportedVersion;
            private string lastUnsupportedError = "None";

            internal Correlator(string marker, Func<uint, uint, long, Identity> resolver) {
                this.marker = marker;
                this.resolve = resolver;
            }

            private void Reset(ResetReason reason) {
                objects.Clear(); keys.Clear(); pending.Clear(); totals.Clear(); resets++;
                resetReasons[(int)reason]++;
                lastResetReason = reason;
            }
            internal void Unsupported(ushort id, byte version, string errorType) {
                lock (gate) {
                    unsupported++;
                    lastUnsupportedId = id;
                    lastUnsupportedVersion = version;
                    lastUnsupportedError = errorType;
                    Reset(ResetReason.UnsupportedEvent);
                }
            }
            private string ResetDetails() {
                if (resets == 0) return "";
                return String.Format(CultureInfo.InvariantCulture,
                    "LastReason={0} FileObjectLimitResets={1} FileKeyLimitResets={2} PendingReadLimitResets={3} ReadTotalLimitResets={4} UnsupportedEventResets={5} TraceLossResets={6} LastUnsupportedId={7} LastUnsupportedVersion={8} LastUnsupportedError={9}",
                    lastResetReason, resetReasons[(int)ResetReason.FileObjectLimit], resetReasons[(int)ResetReason.FileKeyLimit],
                    resetReasons[(int)ResetReason.PendingReadLimit], resetReasons[(int)ResetReason.ReadTotalLimit],
                    resetReasons[(int)ResetReason.UnsupportedEvent], resetReasons[(int)ResetReason.TraceLoss],
                    lastUnsupportedId, lastUnsupportedVersion, lastUnsupportedError);
            }
            internal void Accept(FileEvent e, uint headerPid, long time) {
                lock (gate) {
                    events++;
                    // Bounded memory: fail closed instead of leaving stale correlations.
                    if (objects.Count >= Limit) Reset(ResetReason.FileObjectLimit);
                    else if (keys.Count >= Limit) Reset(ResetReason.FileKeyLimit);
                    else if (pending.Count >= Limit) Reset(ResetReason.PendingReadLimit);
                    else if (totals.Count >= Limit) Reset(ResetReason.ReadTotalLimit);
                    if (e.Id != 24 && e.Irp != 0 && pending.Remove(e.Irp)) abandoned++;
                    switch (e.Id) {
                        case 10:
                            if (e.FileKey != 0) {
                                keys.Remove(e.FileKey);
                                string device = SnapshotDevice(e.Path, marker);
                                if (device != null) keys[e.FileKey] = device;
                            }
                            break;
                        case 11:
                            keys.Remove(e.FileKey);
                            break;
                        case 12:
                            if (e.FileObject != 0) {
                                // Remember even a non-matching open until Close, but never its path.
                                // A stale positive FileKey must not override a known non-target object.
                                objects[e.FileObject] = SnapshotDevice(e.Path, marker);
                            }
                            break;
                        case 14:
                            objects.Remove(e.FileObject);
                            break;
                        case 15:
                            if (e.Irp == 0 || e.Requested == 0) break;
                            string byObject, byKey;
                            bool knownObject = objects.TryGetValue(e.FileObject, out byObject);
                            keys.TryGetValue(e.FileKey, out byKey);
                            if (knownObject && byObject == null) break;
                            if (byObject != null && byKey != null && byObject != byKey) { invalid++; break; }
                            string target = byObject ?? byKey;
                            if (target == null) break;
                            PendingRead read = new PendingRead();
                            read.Device = target; read.HeaderPid = headerPid; read.IssuingTid = e.IssuingTid;
                            read.Time = time; read.Requested = e.Requested;
                            read.Identity = resolve(headerPid, e.IssuingTid, time);
                            pending[e.Irp] = read; matched++;
                            break;
                        case 24:
                            PendingRead request;
                            if (e.Irp == 0 || !pending.TryGetValue(e.Irp, out request)) break;
                            pending.Remove(e.Irp);
                            if (time < request.Time || time - request.Time > PendingLifetime || e.Actual > request.Requested) {
                                invalid++; break;
                            }
                            if (e.Status != 0 || e.Actual == 0) { failedOrEmpty++; break; }
                            completed++;
                            Identity identity = request.Identity;
                            string group = String.Format(CultureInfo.InvariantCulture, "{0}|{1}|{2}|{3}|{4}",
                                request.Device, identity.Pid, identity.Start, identity.Source, request.HeaderPid);
                            ReadTotal total;
                            if (!totals.TryGetValue(group, out total)) {
                                total = new ReadTotal(); total.First = request; totals[group] = total;
                            }
                            total.Count++; total.Requested += request.Requested; total.Actual += e.Actual;
                            break;
                    }
                }
            }

            internal List<ReadTotal> Drain(uint lost, uint lostBuffers, out bool lossChanged, out ulong resetCount, out string resetDetails) {
                lock (gate) {
                    lossChanged = lost != eventsLost || lostBuffers != buffersLost;
                    if (lossChanged) {
                        eventsLost = lost; buffersLost = lostBuffers;
                        Reset(ResetReason.TraceLoss); // discard the uncertain interval and stale pointer mappings
                    }
                    resetCount = resets;
                    resetDetails = ResetDetails();
                    long cutoff = DateTime.UtcNow.ToFileTimeUtc() - PendingLifetime;
                    List<ulong> expired = new List<ulong>();
                    foreach (KeyValuePair<ulong, PendingRead> pair in pending)
                        if (pair.Value.Time < cutoff) expired.Add(pair.Key);
                    foreach (ulong irp in expired) { pending.Remove(irp); abandoned++; }
                    List<ReadTotal> result = new List<ReadTotal>(totals.Values);
                    totals.Clear();
                    return result;
                }
            }
            internal string Summary() {
                lock (gate) {
                    return String.Format(CultureInfo.InvariantCulture,
                        "SUMMARY Events={0} MatchingRequests={1} Completed={2} FailedOrEmpty={3} Invalid={4} Abandoned={5} Pending={6} Unsupported={7} Resets={8} EventsLost={9} RealTimeBuffersLost={10}",
                        events, matched, completed, failedOrEmpty, invalid, abandoned, pending.Count, unsupported, resets, eventsLost, buffersLost);
                }
            }
        }

        private static void Check(uint status, string operation) {
            if (status != 0) throw new Win32Exception(unchecked((int)status), operation + " failed (" + status + ").");
        }

        private static void Receive(IntPtr record, Correlator correlator) {
            // An exception must never escape a managed callback into ProcessTrace.
            ushort id = 0;
            byte version = 0;
            try {
                Native.EventRecord e = (Native.EventRecord)Marshal.PtrToStructure(record, typeof(Native.EventRecord));
                if (e.ProviderId != FileProvider || e.Id < 10 || e.Id > 25) return;
                id = e.Id; version = e.Version;
                int width = (e.HeaderFlags & 0x40) != 0 ? 8 : ((e.HeaderFlags & 0x20) != 0 ? 4 : 0);
                Payload payload = new Payload { Data = e.UserData, Length = e.UserDataLength, PointerSize = width };
                if (e.TimeStamp <= 0 || e.TimeStamp > MaxFileTime)
                    throw new InvalidDataException("Invalid ETW timestamp.");
                correlator.Accept(Decode(e.Id, e.Version, payload), e.ProcessId, e.TimeStamp);
            }
            catch (Exception ex) { correlator.Unsupported(id, version, ex.GetType().Name); }
        }

        private static void Report(Correlator correlator, Native.TraceProperties properties, ref ulong lastReset, Action<string> output, Action<ReadTotal, string> onRead) {
            bool lost;
            ulong resets;
            string resetDetails;
            List<ReadTotal> totals = correlator.Drain(properties.EventsLost, properties.RealTimeBuffersLost,
                out lost, out resets, out resetDetails);
            if (lost || resets != lastReset) {
                output(String.Format(CultureInfo.InvariantCulture, "WARNING Correlation reset; coverage degraded. EventsLost={0} RealTimeBuffersLost={1} Resets={2} {3}",
                    properties.EventsLost, properties.RealTimeBuffersLost, resets, resetDetails));
                lastReset = resets;
            }
            foreach (ReadTotal total in totals) {
                PendingRead read = total.First;
                Identity identity = read.Identity;
                string start = identity.Start == 0 ? "Unknown" : DateTime.FromFileTimeUtc(identity.Start).ToString("o", CultureInfo.InvariantCulture);
                string readTime = DateTime.FromFileTimeUtc(read.Time).ToString("o", CultureInfo.InvariantCulture);
                string line = String.Format(CultureInfo.InvariantCulture, "READ Snapshot={0} PID={1} HeaderPID={2} Attribution={3} ProcessStartUtc={4} Image={5} FirstIssuingTID={6} Reads={7} Requested={8} Actual={9} Status=0x00000000 FirstReadUtc={10}",
                    read.Device, identity.Pid, read.HeaderPid, identity.Source, start, identity.Image,
                    read.IssuingTid, total.Count, total.Requested, total.Actual, readTime);
                if (onRead == null) output(line); else onRead(total, line);
            }
        }

        public static void Run(int durationSeconds, string marker) {
            if (durationSeconds < 1 || durationSeconds > 600) throw new ArgumentOutOfRangeException("durationSeconds");
            if (!String.IsNullOrEmpty(marker) && (Path.GetFileName(marker) != marker || marker.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0))
                throw new ArgumentException("Marker must be a filename, not a path.", "marker");
            RunCore(durationSeconds, marker, SessionName, Guid.Empty, null,
                delegate(string line) { Console.WriteLine(line); Console.Out.Flush(); }, null, null);
        }

        private static void RunCore(int durationSeconds, string marker, string sessionName, Guid sessionGuid,
            Func<bool> stopRequested, Action<string> output, Action<ReadTotal, string> onRead, Action<string> tick) {
            Native.CheckLayout();
            Correlator correlator = new Correlator(marker, ResolveIdentity);
            ulong session = 0, consumer = Native.InvalidTrace;
            ulong lastReset = 0;
            bool ownSession = false, stopped = false, closed = false, workerStarted = false;
            IntPtr loggerName = IntPtr.Zero;
            Thread worker = null;
            uint workerStatus = 0, closeStatus = 0;
            Exception workerException = null;
            ManualResetEvent cancel = new ManualResetEvent(false);
            ConsoleCancelEventHandler cancelHandler = delegate(object sender, ConsoleCancelEventArgs args) {
                args.Cancel = true;
                try { cancel.Set(); } catch (ObjectDisposedException) { }
            };
            Native.RecordCallback callback = delegate(IntPtr record) { Receive(record, correlator); };
            Native.TraceProperties finalProperties = new Native.TraceProperties();
            if (stopRequested == null) Console.CancelKeyPress += cancelHandler;
            try {
                IntPtr properties = Native.Properties(sessionGuid);
                try {
                    uint result = Native.StartTraceW(out session, sessionName, properties);
                    if (result == 183) throw new InvalidOperationException("ETW session already exists. Do not stop it unless you have verified it is orphaned.");
                    Check(result, "StartTraceW"); ownSession = true;
                }
                finally { Marshal.FreeHGlobal(properties); }

                loggerName = Marshal.StringToHGlobalUni(sessionName);
                Native.TraceLogfile logfile = new Native.TraceLogfile();
                logfile.LoggerName = loggerName;
                logfile.ProcessTraceMode = 0x10000100; // EVENT_RECORD | REAL_TIME (not RAW_TIMESTAMP)
                logfile.EventRecordCallback = Marshal.GetFunctionPointerForDelegate(callback);
                consumer = Native.OpenTraceW(ref logfile);
                if (consumer == Native.InvalidTrace) {
                    int error = Marshal.GetLastWin32Error();
                    throw new Win32Exception(error, "OpenTraceW returned an invalid handle (" + error + ").");
                }
                Guid provider = FileProvider;
                Check(Native.EnableTraceEx2(session, ref provider, 1, 4, 0x1f0, 0, 0, IntPtr.Zero), "EnableTraceEx2");

                ulong workerHandle = consumer;
                worker = new Thread(delegate() {
                    try { workerStatus = Native.ProcessTrace(new ulong[] { workerHandle }, 1, IntPtr.Zero, IntPtr.Zero); }
                    catch (Exception ex) { workerException = ex; }
                    finally { GC.KeepAlive(callback); }
                });
                worker.IsBackground = true;
                worker.Start();
                workerStarted = true;
                Stopwatch clock = Stopwatch.StartNew();
                output(String.Format(CultureInfo.InvariantCulture, "READY Session={0} DurationSeconds={1} RawETL=False", sessionName, durationSeconds));
                if (tick != null) tick(correlator.Summary());
                while (!cancel.WaitOne(1000) && (durationSeconds == 0 || clock.Elapsed.TotalSeconds < durationSeconds)
                    && (stopRequested == null || !stopRequested())) {
                    if (!worker.IsAlive) throw new InvalidOperationException("ProcessTrace exited before the collector stopped.", workerException ?? new Win32Exception((int)workerStatus));
                    Native.TraceProperties current;
                    Check(Native.Control(session, Native.Query, out current), "ControlTraceW QUERY");
                    Report(correlator, current, ref lastReset, output, onRead);
                    if (tick != null) tick(correlator.Summary());
                }
            }
            finally {
                try {
                    if (ownSession) {
                        uint status = Native.Control(session, Native.Stop, out finalProperties);
                        stopped = status == 0;
                        if (!stopped) output("WARNING Failed to stop owned session. Win32=" + status);
                    }
                    if (workerStarted && !worker.Join(10000)) {
                        closeStatus = Native.CloseTrace(consumer); closed = true;
                        if (!worker.Join(5000)) output("WARNING ETW consumer did not terminate promptly.");
                    }
                    if (consumer != Native.InvalidTrace && !closed) closeStatus = Native.CloseTrace(consumer);
                    // ERROR_CTX_CLOSE_PENDING is expected if ProcessTrace is still unwinding.
                    if (closeStatus != 0 && !(closed && closeStatus == 7007))
                        output("WARNING CloseTrace failed. Win32=" + closeStatus);
                    if (stopped && (worker == null || !worker.IsAlive)) Report(correlator, finalProperties, ref lastReset, output, onRead);
                    output(correlator.Summary());
                }
                finally {
                    if (stopRequested == null) Console.CancelKeyPress -= cancelHandler;
                    cancel.Dispose();
                    if (loggerName != IntPtr.Zero && (worker == null || !worker.IsAlive)) Marshal.FreeHGlobal(loggerName);
                    GC.KeepAlive(callback);
                }
            }
            if (!stopped || (worker != null && worker.IsAlive)) throw new InvalidOperationException("Collector shutdown was incomplete.");
            if (closeStatus != 0 && !(closed && closeStatus == 7007)) Check(closeStatus, "CloseTrace");
            if (workerException != null) throw new InvalidOperationException("ProcessTrace failed.", workerException);
            // ERROR_CANCELLED is expected if CloseTrace was necessary to unblock the consumer.
            if (workerStatus != 0 && !(closed && workerStatus == 1223)) Check(workerStatus, "ProcessTrace");
        }

        private static void Assert(bool condition, string message) {
            if (!condition) throw new InvalidOperationException("Self-test failed: " + message);
        }
        private static FileEvent DecodeTest(ushort id, byte version, int width, byte[] bytes) {
            IntPtr memory = Marshal.AllocHGlobal(bytes.Length);
            try {
                Marshal.Copy(bytes, 0, memory, bytes.Length);
                return Decode(id, version, new Payload { Data = memory, Length = bytes.Length, PointerSize = width });
            }
            finally { Marshal.FreeHGlobal(memory); }
        }
        private static byte[] TestBytes(Action<BinaryWriter> write) {
            using (MemoryStream stream = new MemoryStream()) {
                using (BinaryWriter writer = new BinaryWriter(stream)) { write(writer); return stream.ToArray(); }
            }
        }
        private static List<ReadTotal> TestDrain(Correlator c, uint eventsLost) {
            bool loss;
            ulong resets;
            string resetDetails;
            return c.Drain(eventsLost, 0, out loss, out resets, out resetDetails);
        }

        public static void SelfTest() {
            Native.CheckLayout();
            const string marker = "ParanoidPlus-ETW-test.dat";
            const string path = @"\Device\HarddiskVolumeShadowCopy24\ParanoidPlus-ETW-test.dat";
            FileEvent opened = DecodeTest(12, 1, 8, TestBytes(delegate(BinaryWriter w) {
                w.Write(101UL); w.Write(201UL); w.Write(123U); w.Write(0U); w.Write(0U); w.Write(0U);
                w.Write(Encoding.Unicode.GetBytes(path + "\0"));
            }));
            Assert(opened.FileObject == 201 && opened.Path == path, "v1 x64 Create");
            FileEvent read = DecodeTest(15, 1, 8, TestBytes(delegate(BinaryWriter w) {
                w.Write(0UL); w.Write(301UL); w.Write(201UL); w.Write(401UL); w.Write(123U); w.Write(65536U);
                w.Write(0U); w.Write(0U);
            }));
            Assert(read.Irp == 301 && read.FileObject == 201 && read.FileKey == 401 && read.Requested == 65536 && read.IssuingTid == 123, "v1 x64 Read");
            FileEvent complete = DecodeTest(24, 0, 8, TestBytes(delegate(BinaryWriter w) {
                w.Write(301UL); w.Write(32768UL); w.Write(0U);
            }));
            Assert(complete.Actual == 32768 && complete.Irp == 301 && complete.Status == 0, "x64 completion");
            FileEvent old = DecodeTest(15, 0, 4, TestBytes(delegate(BinaryWriter w) {
                w.Write(0UL); w.Write(301U); w.Write(123U); w.Write(201U); w.Write(401U); w.Write(65536U); w.Write(0U);
            }));
            Assert(old.Irp == 301 && old.FileObject == 201 && old.FileKey == 401 && old.Requested == 65536 && old.IssuingTid == 0, "v0 x86 Read");
            FileEvent oldOpen = DecodeTest(12, 0, 4, TestBytes(delegate(BinaryWriter w) {
                w.Write(101U); w.Write(123U); w.Write(201U); w.Write(0U); w.Write(0U); w.Write(0U);
                w.Write(Encoding.Unicode.GetBytes(path + "\0"));
            }));
            Assert(oldOpen.FileObject == 201 && oldOpen.Path == path, "v0 x86 Create");
            FileEvent old64 = DecodeTest(15, 0, 8, TestBytes(delegate(BinaryWriter w) {
                w.Write(0UL); w.Write(301UL); w.Write(123UL); w.Write(201UL); w.Write(401UL); w.Write(65536U); w.Write(0U);
            }));
            Assert(old64.Irp == 301 && old64.FileObject == 201 && old64.FileKey == 401 && old64.Requested == 65536, "v0 x64 Read");
            FileEvent nameEvent = DecodeTest(10, 0, 8, TestBytes(delegate(BinaryWriter w) {
                w.Write(401UL); w.Write(Encoding.Unicode.GetBytes(path + "\0"));
            }));
            Assert(nameEvent.FileKey == 401 && nameEvent.Path == path, "x64 NameCreate");
            bool truncated = false;
            try { DecodeTest(15, 1, 8, new byte[8]); } catch (InvalidDataException) { truncated = true; }
            Assert(truncated, "truncated input rejected");
            Assert(SnapshotDevice(path, marker) == "HarddiskVolumeShadowCopy24", "snapshot path");
            Assert(SnapshotDevice(@"\Device\HarddiskVolumeShadowCopy24fake\" + marker, marker) == null, "device boundary");
            Assert(SnapshotDevice(@"\Device\HarddiskVolume3\" + marker, marker) == null, "live file");
            Assert(SnapshotDevice(path, "different.dat") == null, "marker filter");
            long now = DateTime.UtcNow.ToFileTimeUtc();
            Correlator c = new Correlator(marker, delegate(uint pid, uint tid, long time) {
                return new Identity { Pid = pid, Start = now - 1, Source = "Test", Image = "test.exe" };
            });
            c.Accept(opened, 111, now); c.Accept(read, 123, now); c.Accept(complete, 4, now + 1);
            List<ReadTotal> totals = TestDrain(c, 0);
            Assert(totals.Count == 1 && totals[0].Actual == 32768 && totals[0].Requested == 65536 && totals[0].First.Identity.Pid == 123, "completed bytes and requester, not completer");
            c.Accept(new FileEvent { Id = 14, FileObject = 201 }, 4, now);
            c.Accept(read, 123, now); c.Accept(complete, 4, now + 1);
            Assert(TestDrain(c, 0).Count == 0, "closed object retired");
            c.Accept(nameEvent, 4, now);
            c.Accept(read, 123, now); c.Accept(complete, 4, now + 1);
            Assert(TestDrain(c, 0).Count == 1, "name-key fallback");
            c.Accept(new FileEvent { Id = 11, FileKey = 401 }, 4, now);
            c.Accept(read, 123, now); c.Accept(complete, 4, now + 1);
            Assert(TestDrain(c, 0).Count == 0, "deleted name key retired");
            c.Accept(nameEvent, 4, now);
            c.Accept(new FileEvent { Id = 12, FileObject = 201, Path = @"\Device\HarddiskVolume3\" + marker }, 123, now);
            c.Accept(read, 123, now); c.Accept(complete, 4, now + 1);
            Assert(TestDrain(c, 0).Count == 0, "known live object overrides stale positive key");
            c.Accept(new FileEvent { Id = 14, FileObject = 201 }, 4, now);
            c.Accept(read, 123, now);
            FileEvent unsuccessful = complete; unsuccessful.Status = 0xc0000011;
            c.Accept(unsuccessful, 4, now + 1);
            Assert(TestDrain(c, 0).Count == 0, "failed reads not counted");
            c.Accept(read, 123, now);
            FileEvent empty = complete; empty.Actual = 0;
            c.Accept(empty, 4, now + 1);
            Assert(TestDrain(c, 0).Count == 0, "zero-byte completions not counted");
            c.Accept(read, 123, now); c.Accept(new FileEvent { Id = 16, Irp = read.Irp }, 4, now);
            c.Accept(complete, 4, now + 1);
            Assert(TestDrain(c, 0).Count == 0, "IRP reused for another operation");
            c.Accept(read, 123, now); c.Accept(complete, 4, now + 1);
            Assert(TestDrain(c, 1).Count == 0, "loss discards uncertain totals");
            c.Accept(read, 123, now); c.Accept(complete, 4, now + 1);
            Assert(TestDrain(c, 1).Count == 0, "loss invalidates cached mappings");
            // Exercise the same reporting path used by the standalone and persistent collectors.
            Correlator bounded = new Correlator(marker, delegate(uint pid, uint tid, long time) {
                return new Identity { Pid = pid, Start = now - 1, Source = "Test", Image = "test.exe" };
            });
            for (int i = 1; i <= Correlator.Limit; i++)
                bounded.Accept(new FileEvent { Id = 12, FileObject = (ulong)i }, 4, now);
            bounded.Accept(opened, 111, now);
            List<string> warnings = new List<string>();
            ulong lastReset = 0;
            Native.TraceProperties properties = new Native.TraceProperties();
            Report(bounded, properties, ref lastReset, warnings.Add, null);
            Assert(warnings.Count == 1 && warnings[0].Contains("LastReason=FileObjectLimit") &&
                warnings[0].Contains("FileObjectLimitResets=1"), "capacity reset reason");
            bounded.Unsupported(15, 2, "InvalidDataException");
            properties.EventsLost = 1;
            Report(bounded, properties, ref lastReset, warnings.Add, null);
            Assert(warnings.Count == 2 && warnings[1].Contains("UnsupportedEventResets=1") &&
                warnings[1].Contains("TraceLossResets=1") && warnings[1].Contains("LastReason=TraceLoss") &&
                warnings[1].Contains("LastUnsupportedId=15 LastUnsupportedVersion=2 LastUnsupportedError=InvalidDataException"),
                "all reset causes retained between polls");
            Report(bounded, properties, ref lastReset, warnings.Add, null);
            Assert(warnings.Count == 2, "no duplicate reset diagnostic");
            Console.WriteLine("SELF-TEST PASS: layout, payload versions, correlation, control, failure, reuse, loss and reset diagnostics.");
        }
    }
}
