using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace LarpCheck
{
    // Только чтение: здесь нет ни WriteProcessMemory, ни CreateRemoteThread, ни TerminateProcess.
    static class Native
    {
        public const uint PROCESS_VM_READ = 0x10, PROCESS_DUP_HANDLE = 0x40, PROCESS_QUERY_INFORMATION = 0x400, PROCESS_QUERY_LIMITED = 0x1000;

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")]
        public static extern int GetProcessId(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DuplicateHandle(IntPtr srcProc, IntPtr src, IntPtr dstProc, out IntPtr dst, uint access, bool inherit, uint options);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool QueryFullProcessImageName(IntPtr h, uint flags, StringBuilder name, ref int size);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);

        [StructLayout(LayoutKind.Sequential)]
        public struct MEMORY_BASIC_INFORMATION
        {
            public IntPtr BaseAddress, AllocationBase;
            public uint AllocationProtect, Partition;
            public IntPtr RegionSize;
            public uint State, Protect, Type, Pad;
        }
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MEMORY_BASIC_INFORMATION mbi, IntPtr len);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct MODULEENTRY32
        {
            public uint dwSize, th32ModuleID, th32ProcessID, GlblcntUsage, ProccntUsage;
            public IntPtr modBaseAddr;
            public uint modBaseSize;
            public IntPtr hModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExePath;
        }
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr CreateToolhelp32Snapshot(uint flags, int pid);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "Module32FirstW")]
        public static extern bool Module32First(IntPtr snap, ref MODULEENTRY32 me);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "Module32NextW")]
        public static extern bool Module32Next(IntPtr snap, ref MODULEENTRY32 me);

        [DllImport("ntdll.dll")]
        public static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int needed);
        [DllImport("ntdll.dll")]
        public static extern int RtlGetCompressionWorkSpaceSize(ushort format, out uint workSize, out uint fragSize);
        [DllImport("ntdll.dll")]
        public static extern int RtlDecompressBufferEx(ushort format, byte[] dst, int dstLen, byte[] src, int srcLen, out int finalLen, byte[] work);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint QueryDosDevice(string name, StringBuilder target, int max);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool GetVolumeInformation(string root, StringBuilder name, int nameLen, out uint serial, out uint maxComp, out uint flags, StringBuilder fs, int fsLen);
        [DllImport("shell32.dll")]
        public static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);

        [StructLayout(LayoutKind.Sequential)]
        public struct FILE_ID_DESCRIPTOR { public uint dwSize; public int Type; public long FileId; public long Pad; }
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern SafeFileHandle OpenFileById(SafeFileHandle vol, ref FILE_ID_DESCRIPTOR id, uint access, uint share, IntPtr sec, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetFinalPathNameByHandle(SafeFileHandle h, StringBuilder path, uint len, uint flags);

        [DllImport("iphlpapi.dll")]
        public static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int cls, int reserved);

        public static string ProcessPath(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED, false, pid);
            if (h == IntPtr.Zero) return "";
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                int n = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString() : "";
            }
            finally { CloseHandle(h); }
        }

        public static List<string> Modules(int pid) { return ModuleList(pid).ConvertAll(m => m.Path); }

        public static List<ModInfo> ModuleList(int pid)
        {
            List<ModInfo> res = new List<ModInfo>();
            IntPtr snap = new IntPtr(-1);
            for (int i = 0; i < 5 && snap == new IntPtr(-1); i++) snap = CreateToolhelp32Snapshot(0x8 | 0x10, pid);
            if (snap == new IntPtr(-1)) return res;
            try
            {
                MODULEENTRY32 me = new MODULEENTRY32();
                me.dwSize = (uint)Marshal.SizeOf(typeof(MODULEENTRY32));
                for (bool ok = Module32First(snap, ref me); ok; ok = Module32Next(snap, ref me)) res.Add(new ModInfo { Path = me.szExePath, Base = me.modBaseAddr.ToInt64(), Size = me.modBaseSize });
            }
            finally { CloseHandle(snap); }
            return res;
        }
    }

    class ModInfo
    {
        public string Path;
        public long Base, Size;
        public bool Has(long a) { return a >= Base && a < Base + Size; }
    }

    // Перевод \Device\HarddiskVolumeN\... и \VOLUME{...-SERIAL}\... в обычные пути.
    static class Volumes
    {
        static readonly Dictionary<string, string> Devices = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        static readonly Dictionary<string, string> Serials = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        static Volumes()
        {
            foreach (string root in Environment.GetLogicalDrives())
            {
                string letter = root.Substring(0, 2);
                StringBuilder sb = new StringBuilder(512);
                if (Native.QueryDosDevice(letter, sb, sb.Capacity) != 0) Devices[sb.ToString()] = letter;
                uint serial, a, b;
                if (Native.GetVolumeInformation(root, null, 0, out serial, out a, out b, null, 0)) Serials[serial.ToString("x8")] = letter;
            }
        }

        // detached = раздел, которого сейчас нет в системе (например, вынутая флешка).
        public static string Resolve(string p, out bool detached)
        {
            detached = false;
            if (p.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase))
            {
                int i = p.IndexOf('\\', 8);
                if (i < 0) return p;
                string letter;
                if (Devices.TryGetValue(p.Substring(0, i), out letter)) return letter + p.Substring(i);
                detached = p.StartsWith("\\Device\\HarddiskVolume", StringComparison.OrdinalIgnoreCase);
                return p;
            }
            if (p.StartsWith("\\VOLUME{", StringComparison.OrdinalIgnoreCase))
            {
                int i = p.IndexOf('}');
                int d = p.LastIndexOf('-', i > 0 ? i : 0);
                if (i < 0 || d < 0) return p;
                string letter;
                if (Serials.TryGetValue(p.Substring(d + 1, i - d - 1), out letter)) return letter + p.Substring(i + 1);
                detached = true;
                return p;
            }
            return p;
        }
    }

    public enum SigState { Signed, Unsigned, Untrusted, Tampered, Unknown }

    public class SigResult
    {
        public SigState State;
        public string Signer = "";
        public bool Good { get { return State == SigState.Signed; } }
        public string Text
        {
            get
            {
                switch (State)
                {
                    case SigState.Signed: return "подпись: " + Signer;
                    case SigState.Unsigned: return "без цифровой подписи";
                    case SigState.Untrusted: return "подпись не доверенная" + (Signer.Length > 0 ? " (" + Signer + ")" : "");
                    case SigState.Tampered: return "ФАЙЛ ИЗМЕНЁН после подписи (" + Signer + ")";
                    default: return "подпись проверить не удалось";
                }
            }
        }
    }

    static class Sig
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct FileInfoW { public uint cb; public string path; public IntPtr file; public IntPtr subject; }
        [StructLayout(LayoutKind.Sequential)]
        struct TrustData
        {
            public uint cb; public IntPtr policy, sip; public uint ui, revoke, choice; public IntPtr info;
            public uint action; public IntPtr state, url; public uint flags, uiCtx; public IntPtr settings;
        }
        [DllImport("wintrust.dll")]
        static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref TrustData data);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string alg, IntPtr policy, uint flags);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeFileHandle file, ref int len, byte[] hash, uint flags);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, int len, uint flags, IntPtr prev);
        [DllImport("wintrust.dll")]
        static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr cat, uint flags);
        [DllImport("wintrust.dll")]
        static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);

        static readonly Guid Verify = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        // Lazy: если файл уже проверяет другой поток, ждём его, а не считаем хеш второй раз.
        static readonly Dictionary<string, Lazy<SigResult>> Cache = new Dictionary<string, Lazy<SigResult>>(StringComparer.OrdinalIgnoreCase);

        public static SigResult Check(string path)
        {
            Lazy<SigResult> r;
            // Время изменения в ключе: файл могли подменить, пока идёт наблюдение.
            string key;
            try { key = path + "|" + File.GetLastWriteTimeUtc(path).Ticks; }
            catch (Exception) { return new SigResult { State = SigState.Unknown }; } // путь из журнала может быть с ошибкой
            lock (Cache) if (!Cache.TryGetValue(key, out r)) Cache[key] = r = new Lazy<SigResult>(delegate
            {
                try { return CheckCore(path); }
                catch (Exception) { return new SigResult { State = SigState.Unknown }; }
            });
            return r.Value;
        }

        // Заранее проверяет много файлов в несколько потоков. Потоков немного, чтобы не нагружать ПК.
        public static void Warm(IEnumerable<string> paths)
        {
            ParallelOptions o = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(4, Environment.ProcessorCount / 2)) };
            // Большие файлы первыми, иначе последний поток долго работает один.
            string[] order = paths.Distinct(StringComparer.OrdinalIgnoreCase).OrderByDescending(Size).ToArray();
            Parallel.ForEach(Partitioner.Create(order, true), o, delegate (string p) { Check(p); });
        }

        static long Size(string p)
        {
            try { return new FileInfo(p).Length; }
            catch (Exception) { return 0; }
        }

        static SigResult CheckCore(string path)
        {
            if (!File.Exists(path)) return new SigResult { State = SigState.Unknown };
            uint code = Trust(path);
            if (code == 0) return new SigResult { State = SigState.Signed, Signer = Signer(path) };
            if (code == 0x80096010) return new SigResult { State = SigState.Tampered, Signer = Signer(path) };
            if (InCatalog(path, "SHA256") || Paths.InWindows(path) && InCatalog(path, "SHA1"))
                return new SigResult { State = SigState.Signed, Signer = "каталог Windows" };
            if (code == 0x800B0100 || code == 0x800B0003 || code == 0x800B0001) return new SigResult { State = SigState.Unsigned };
            if (code == 0x80092003) return new SigResult { State = SigState.Unknown };
            return new SigResult { State = SigState.Untrusted, Signer = Signer(path) };
        }

        static uint Trust(string path)
        {
            FileInfoW fi = new FileInfoW { path = path };
            fi.cb = (uint)Marshal.SizeOf(typeof(FileInfoW));
            IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FileInfoW)));
            Marshal.StructureToPtr(fi, p, false);
            try
            {
                TrustData d = new TrustData();
                d.cb = (uint)Marshal.SizeOf(typeof(TrustData));
                d.ui = 2;               // без окон
                d.choice = 1;           // файл
                d.info = p;
                d.action = 1;           // проверить
                d.flags = 0x10 | 0x1000; // не проверять отзыв и не ходить в сеть
                uint res = WinVerifyTrust(new IntPtr(-1), Verify, ref d);
                d.action = 2;           // освободить
                WinVerifyTrust(new IntPtr(-1), Verify, ref d);
                return res;
            }
            finally
            {
                Marshal.DestroyStructure(p, typeof(FileInfoW));
                Marshal.FreeHGlobal(p);
            }
        }

        static bool InCatalog(string path, string alg)
        {
            IntPtr admin;
            if (!CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, alg, IntPtr.Zero, 0)) return false;
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    int len = 64;
                    byte[] hash = new byte[64];
                    if (!CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle, ref len, hash, 0)) return false;
                    IntPtr cat = CryptCATAdminEnumCatalogFromHash(admin, hash, len, 0, IntPtr.Zero);
                    if (cat == IntPtr.Zero) return false;
                    CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                    return true;
                }
            }
            finally { CryptCATAdminReleaseContext(admin, 0); }
        }

        static string Signer(string path)
        {
            try { return new X509Certificate2(X509Certificate.CreateFromSignedFile(path)).GetNameInfo(X509NameType.SimpleName, false); }
            catch (Exception) { return "?"; }
        }
    }
}
