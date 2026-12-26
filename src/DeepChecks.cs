using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace LarpCheck
{
    static class DeepNative
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct THREADENTRY32 { public uint dwSize, cntUsage, id, owner; public int basePri, deltaPri; public uint flags; }
        [DllImport("kernel32.dll")] public static extern bool Thread32First(IntPtr snap, ref THREADENTRY32 te);
        [DllImport("kernel32.dll")] public static extern bool Thread32Next(IntPtr snap, ref THREADENTRY32 te);
        [DllImport("kernel32.dll")] public static extern IntPtr OpenThread(uint access, bool inherit, uint id);
        [DllImport("ntdll.dll")] public static extern int NtQueryInformationThread(IntPtr thread, int cls, out IntPtr value, int len, IntPtr ret);

        public delegate bool EnumProc(IntPtr hwnd, IntPtr l);
        [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
        [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
        [DllImport("user32.dll")] public static extern bool GetWindowDisplayAffinity(IntPtr hwnd, out uint affinity);
        [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int pid);

        public static byte[] Read(IntPtr process, long at, int n)
        {
            byte[] b = new byte[n];
            IntPtr got;
            return Native.ReadProcessMemory(process, new IntPtr(at), b, new IntPtr(n), out got) && got.ToInt32() == n ? b : null;
        }
    }

    // Поток, который начался не внутри DLL, почти всегда создан внедрённым кодом.
    class ThreadCheck : ICheck
    {
        public string Name { get { return "Потоки без файла"; } }

        public void Run(ScanContext c)
        {
            foreach (ProcInfo p in c.Java)
            {
                List<long> starts = Starts(p.Pid);
                List<ModInfo> mods = Native.ModuleList(p.Pid);
                if (starts.Count == 0 || mods.Count == 0) continue;
                List<long> odd = starts.Where(a => !mods.Any(m => m.Has(a))).Distinct().ToList();
                if (odd.Count == 0) continue;
                // DLL могла загрузиться между двумя запросами, поэтому список берём ещё раз.
                System.Threading.Thread.Sleep(200);
                mods = Native.ModuleList(p.Pid);
                IntPtr h = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION, false, p.Pid);
                if (h == IntPtr.Zero) continue;
                try
                {
                    foreach (long a in odd.Where(x => mods.Count > 0 && !mods.Any(m => m.Has(x))))
                    {
                        Native.MEMORY_BASIC_INFORMATION mbi;
                        if (Native.VirtualQueryEx(h, new IntPtr(a), out mbi, new IntPtr(Marshal.SizeOf(typeof(Native.MEMORY_BASIC_INFORMATION)))) == IntPtr.Zero) continue;
                        string at = "адрес 0x" + a.ToString("X");
                        if (mbi.State != 0x1000)
                            c.Add(Severity.Medium, "Игра", "В игре есть поток, код которого уже удалён", "Загрузчик мог внедрить код и стереть его. Реже так остаётся после выгруженной DLL.", at, null);
                        else if (mbi.Type == 0x1000000)
                            c.Add(Severity.High, "Игра", "В игре работает DLL, скрытая из списка", "Поток выполняет код модуля, которого Windows не показывает среди загруженных.", at, null);
                        else
                            c.Add(Severity.High, "Игра", "В игре работает код без файла", "Поток запущен из памяти, за которой нет ни одной DLL. Так работают скрытые инжекторы.", at, null);
                    }
                }
                finally { Native.CloseHandle(h); }
            }
        }

        static List<long> Starts(int pid)
        {
            List<long> res = new List<long>();
            IntPtr snap = Native.CreateToolhelp32Snapshot(4, 0);
            if (snap == new IntPtr(-1)) return res;
            try
            {
                DeepNative.THREADENTRY32 te = new DeepNative.THREADENTRY32();
                te.dwSize = (uint)Marshal.SizeOf(typeof(DeepNative.THREADENTRY32));
                for (bool ok = DeepNative.Thread32First(snap, ref te); ok; ok = DeepNative.Thread32Next(snap, ref te))
                {
                    if (te.owner != pid) continue;
                    IntPtr t = DeepNative.OpenThread(0x40, false, te.id);
                    if (t == IntPtr.Zero) continue;
                    IntPtr start;
                    if (DeepNative.NtQueryInformationThread(t, 9, out start, IntPtr.Size, IntPtr.Zero) == 0 && start != IntPtr.Zero) res.Add(start.ToInt64());
                    Native.CloseHandle(t);
                }
            }
            finally { Native.CloseHandle(snap); }
            return res;
        }
    }

    // Сравнивает начало важных функций в памяти игры с файлом на диске.
    class HookCheck : ICheck
    {
        public string Name { get { return "Перехваты функций игры"; } }

        static readonly Dictionary<string, string[]> Watch = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            { "opengl32.dll", new[] { "wglSwapBuffers", "glDrawElements", "glDrawArrays", "glClear", "glViewport" } },
            { "gdi32.dll", new[] { "SwapBuffers" } },
            { "user32.dll", new[] { "GetAsyncKeyState", "GetKeyState", "GetCursorPos", "SetCursorPos", "GetRawInputData", "SendInput", "SetWindowDisplayAffinity" } },
            { "ws2_32.dll", new[] { "connect", "send", "recv", "WSASend", "WSARecv" } },
            { "glfw.dll", new[] { "glfwSwapBuffers", "glfwPollEvents", "glfwGetKey", "glfwGetMouseButton", "glfwGetCursorPos", "glfwSetCursorPos" } },
            { "glfw3.dll", new[] { "glfwSwapBuffers", "glfwPollEvents", "glfwGetKey", "glfwGetMouseButton", "glfwGetCursorPos", "glfwSetCursorPos" } },
            { "jvm.dll", new[] { "JNI_GetCreatedJavaVMs", "JVM_DefineClass", "JVM_DefineClassWithSource" } }
        };

        public void Run(ScanContext c)
        {
            foreach (ProcInfo p in c.Java)
            {
                List<ModInfo> mods = Native.ModuleList(p.Pid);
                IntPtr h = Native.OpenProcess(Native.PROCESS_VM_READ | Native.PROCESS_QUERY_INFORMATION, false, p.Pid);
                if (h == IntPtr.Zero) continue;
                List<string> hidden = new List<string>(), changed = new List<string>(), known = new List<string>();
                Dictionary<string, List<string>> foreign = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    foreach (ModInfo m in mods)
                    {
                        string dll = Paths.SafeName(m.Path).ToLowerInvariant();
                        string[] names;
                        if (!Watch.TryGetValue(dll, out names)) continue;
                        PeFile pe = PeFile.Load(m.Path);
                        if (pe == null) continue;
                        foreach (string n in names)
                        {
                            uint rva;
                            byte[] disk = pe.Code(n, 16, out rva);
                            if (disk == null) continue;
                            byte[] mem = DeepNative.Read(h, m.Base + rva, 16);
                            if (mem == null || mem.SequenceEqual(disk)) continue;
                            long target = Follow(h, m.Base + rva);
                            ModInfo owner = mods.FirstOrDefault(x => x.Has(target));
                            if (owner == null) hidden.Add(n + " (" + dll + ")");
                            else if (ReferenceEquals(owner, m)) changed.Add(n + " (" + dll + ")");
                            else if (Sig.Check(owner.Path).Good) known.Add(n + " → " + Paths.SafeName(owner.Path));
                            else
                            {
                                List<string> l;
                                if (!foreign.TryGetValue(owner.Path, out l)) foreign[owner.Path] = l = new List<string>();
                                l.Add(n + " (" + dll + ")");
                            }
                        }
                    }
                }
                finally { Native.CloseHandle(h); }

                if (hidden.Count > 0)
                    c.Add(Severity.High, "Игра", "Функции игры перехвачены кодом без файла", "Через них чит рисует меню и ESP, жмёт кнопки или меняет сеть. Обычные оверлеи ведут в свою DLL, а здесь её нет.", null, null).Items = hidden;
                foreach (KeyValuePair<string, List<string>> kv in foreign)
                    c.Add(Severity.Medium, "Игра", "Функции игры перехватила неподписанная DLL: " + Paths.SafeName(kv.Key), "Так работают и оверлеи, и читы. Проверьте, что это за программа.", kv.Key, null).Items = kv.Value;
                if (changed.Count > 0)
                    c.Add(Severity.Low, "Игра", "Начало функций игры изменено", "Куда ведёт изменение, определить не удалось.", null, null).Items = changed;
                if (known.Count > 0)
                    c.Add(Severity.Info, "Игра", "Перехваты от подписанных программ: " + known.Count, "Обычно это Discord, Steam, запись экрана или антивирус.", null, null).Items = known;
            }
        }

        // Идёт по цепочке переходов до места, где код действительно выполняется.
        static long Follow(IntPtr h, long at)
        {
            for (int hop = 0; hop < 6; hop++)
            {
                byte[] b = DeepNative.Read(h, at, 16);
                if (b == null) return at;
                int i = b[0] == 0xF3 && b[1] == 0x0F && b[2] == 0x1E && b[3] == 0xFA ? 4 : 0; // endbr64
                if (b[i] == 0x48 && b[i + 1] == 0xFF && b[i + 2] == 0x25) i++;
                if (b[i] == 0xE9) at += i + 5 + BitConverter.ToInt32(b, i + 1);
                else if (b[i] == 0xEB) at += i + 2 + (sbyte)b[i + 1];
                else if (b[i] == 0xFF && b[i + 1] == 0x25)
                {
                    byte[] q = DeepNative.Read(h, at + i + 6 + BitConverter.ToInt32(b, i + 2), 8);
                    if (q == null) return at;
                    at = BitConverter.ToInt64(q, 0);
                }
                else if (i == 0 && (b[0] == 0x48 || b[0] == 0x49) && b[1] >= 0xB8 && b[1] <= 0xBF) at = BitConverter.ToInt64(b, 2);
                else return at;
            }
            return at;
        }
    }

    class PeFile
    {
        static readonly Dictionary<string, PeFile> Cache = new Dictionary<string, PeFile>(StringComparer.OrdinalIgnoreCase);
        byte[] data;
        readonly List<uint[]> sections = new List<uint[]>();
        readonly Dictionary<string, uint> exports = new Dictionary<string, uint>();

        public static PeFile Load(string path)
        {
            PeFile f;
            lock (Cache)
            {
                if (Cache.TryGetValue(path, out f)) return f;
                try { f = new PeFile(); f.Parse(File.ReadAllBytes(path)); }
                catch (IOException) { f = null; }
                catch (UnauthorizedAccessException) { f = null; }
                catch (ArgumentException) { f = null; }
                catch (IndexOutOfRangeException) { f = null; }
                Cache[path] = f;
                return f;
            }
        }

        void Parse(byte[] b)
        {
            data = b;
            int pe = BitConverter.ToInt32(b, 0x3C), n = BitConverter.ToUInt16(b, pe + 6), opt = BitConverter.ToUInt16(b, pe + 20);
            for (int i = 0; i < n; i++)
            {
                int s = pe + 24 + opt + i * 40;
                sections.Add(new[] { BitConverter.ToUInt32(b, s + 12), BitConverter.ToUInt32(b, s + 16), BitConverter.ToUInt32(b, s + 20) });
            }
            uint dir = BitConverter.ToUInt32(b, pe + 24 + 112), size = BitConverter.ToUInt32(b, pe + 24 + 116);
            int e = Off(dir);
            if (dir == 0 || e < 0) return;
            int count = BitConverter.ToInt32(b, e + 24), funcs = Off(BitConverter.ToUInt32(b, e + 28)), names = Off(BitConverter.ToUInt32(b, e + 32)), ords = Off(BitConverter.ToUInt32(b, e + 36));
            for (int i = 0; i < count; i++)
            {
                int at = Off(BitConverter.ToUInt32(b, names + i * 4)), end = at;
                while (b[end] != 0) end++;
                uint rva = BitConverter.ToUInt32(b, funcs + BitConverter.ToUInt16(b, ords + i * 2) * 4);
                // Адрес внутри таблицы экспорта означает перенаправление в другую DLL.
                if (rva < dir || rva >= dir + size) exports[Encoding.ASCII.GetString(b, at, end - at)] = rva;
            }
        }

        int Off(uint rva)
        {
            foreach (uint[] s in sections) if (rva >= s[0] && rva < s[0] + s[1]) return (int)(rva - s[0] + s[2]);
            return -1;
        }

        public byte[] Code(string name, int n, out uint rva)
        {
            if (!exports.TryGetValue(name, out rva)) return null;
            int o = Off(rva);
            if (o < 0 || o + n > data.Length) return null;
            byte[] r = new byte[n];
            Buffer.BlockCopy(data, o, r, 0, n);
            return r;
        }
    }

    // Меню чита часто прячут от записи экрана: на демонстрации его не видно, а игрок видит.
    class WindowCheck : ICheck
    {
        public string Name { get { return "Окна, скрытые от записи"; } }

        public void Run(ScanContext c)
        {
            Dictionary<int, int> found = new Dictionary<int, int>();
            DeepNative.EnumWindows(delegate (IntPtr w, IntPtr l)
            {
                uint a;
                int pid;
                if (DeepNative.IsWindowVisible(w) && DeepNative.GetWindowDisplayAffinity(w, out a) && a != 0)
                {
                    DeepNative.GetWindowThreadProcessId(w, out pid);
                    int n;
                    found.TryGetValue(pid, out n);
                    found[pid] = n + 1;
                }
                return true;
            }, IntPtr.Zero);

            foreach (int pid in found.Keys)
            {
                if (c.Java.Any(x => x.Pid == pid))
                {
                    c.Add(Severity.High, "Экран", "Minecraft прячет окно от записи экрана", "Обычная игра так не делает. На демонстрации вы можете видеть не всё, что видит игрок.", null, null);
                    continue;
                }
                string path = Native.ProcessPath(pid);
                if (path.Length == 0) continue;
                SigResult s = Sig.Check(path);
                c.Add(s.Good ? Severity.Info : Severity.Medium, "Экран", "Программа прячет окно от записи экрана: " + Paths.SafeName(path),
                    s.Text + (s.Good ? ". Так делают менеджеры паролей и банковские программы." : ". Попросите игрока снять это окно телефоном."), path, null);
            }
        }
    }

    // Что умеет файл: внедряться в процессы, подключаться к Java, содержит ли он функции читов.
    static class Content
    {
        const int MaxSize = 64 << 20;
        static readonly string[] Marks = { "writeprocessmemory", "createremotethread", "ntcreatethreadex", "queueuserapc", "jni_getcreatedjavavms", "net/minecraft", "jvm.dll", "javaw.exe" };
        static readonly Dictionary<string, Finding> Cache = new Dictionary<string, Finding>(StringComparer.OrdinalIgnoreCase);

        // null: ничего подозрительного.
        public static Finding Judge(string path, WordList words)
        {
            FileInfo f;
            try { f = new FileInfo(path); if (!f.Exists || f.Length < 1024 || f.Length > MaxSize) return null; }
            catch (ArgumentException) { return null; }
            catch (IOException) { return null; }
            string key = path + "|" + f.Length + "|" + f.LastWriteTimeUtc.Ticks;
            Finding r;
            lock (Cache) if (Cache.TryGetValue(key, out r)) return r;
            try { r = Core(f, words); }
            catch (IOException) { r = null; }
            catch (UnauthorizedAccessException) { r = null; }
            lock (Cache) Cache[key] = r;
            return r;
        }

        static Finding Core(FileInfo f, WordList words)
        {
            byte[] b;
            using (FileStream s = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                b = new byte[s.Length];
                int at = 0, n;
                while (at < b.Length && (n = s.Read(b, at, b.Length - at)) > 0) at += n;
            }
            if (b.Length < 2 || b[0] != 'M' || b[1] != 'Z') return null;

            string name;
            if (words.Files.Any(x => x.StartsWith(b.Length + " ")))
            {
                string hash;
                using (SHA256 h = SHA256.Create()) hash = BitConverter.ToString(h.ComputeHash(b)).Replace("-", "").ToLowerInvariant();
                name = words.Files.FirstOrDefault(x => x.StartsWith(b.Length + " " + hash));
                if (name != null) return Make(f, "Файл известного чита", "Файл полностью совпал с образцом из базы: " + name.Substring((b.Length + " " + hash).Length).Trim() + ".", null);
            }

            HashSet<string> m = new Finder(Marks).Scan(b);
            Dictionary<string, int> hits = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            new Searcher(words.Classes).Scan(b, b.Length, hits);
            List<string> rtti = hits.Keys.Where(x => x.StartsWith(Searcher.Cpp)).Take(20).ToList();
            bool inject = m.Contains("writeprocessmemory") && (m.Contains("createremotethread") || m.Contains("ntcreatethreadex") || m.Contains("queueuserapc"));
            bool vm = m.Contains("jni_getcreatedjavavms"), mc = m.Contains("net/minecraft"), java = vm || m.Contains("jvm.dll") || m.Contains("javaw.exe");
            if (rtti.Count == 0 && !(vm && mc) && !(inject && java)) return null;
            if (Sig.Check(f.FullName).Good) return null;

            List<string> why = new List<string>();
            if (rtti.Count > 0) why.Add("содержит функции читов");
            if (vm && mc) why.Add("подключается к работающему Minecraft");
            if (inject && java) why.Add("умеет внедрять код в процесс Java");
            return Make(f, "Файл похож на чит для Minecraft", "Без подписи; " + string.Join("; ", why) + ".", rtti);
        }

        static Finding Make(FileInfo f, string title, string detail, List<string> items)
        {
            Finding r = new Finding { Severity = Severity.High, Category = "Файлы", Title = title + ": " + f.Name, Detail = detail, Path = f.FullName, Time = f.LastWriteTime };
            if (items != null) r.Items = items;
            return r;
        }
    }

    // Ищет набор слов в файле: обычные строки и строки UTF-16.
    unsafe class Finder
    {
        readonly List<KeyValuePair<string, byte[]>> words = new List<KeyValuePair<string, byte[]>>();
        readonly List<int>[] byPair = new List<int>[65536];

        public Finder(string[] list)
        {
            foreach (string w in list)
            {
                Put(w, Encoding.ASCII.GetBytes(w));
                // Имена функций Windows бывают только обычными строками, имена файлов бывают и в UTF-16.
                if (w.EndsWith(".dll") || w.EndsWith(".exe")) Put(w, Encoding.Unicode.GetBytes(w));
            }
        }

        void Put(string w, byte[] b)
        {
            int k = b[0] << 8 | b[1];
            if (byPair[k] == null) byPair[k] = new List<int>();
            byPair[k].Add(words.Count);
            words.Add(new KeyValuePair<string, byte[]>(w, b));
        }

        static byte Low(byte b) { return b >= 'A' && b <= 'Z' ? (byte)(b + 32) : b; }

        public HashSet<string> Scan(byte[] buf)
        {
            HashSet<string> res = new HashSet<string>();
            fixed (byte* p = buf)
            for (int i = 0; i < buf.Length - 1; i++)
            {
                List<int> cand = byPair[Low(p[i]) << 8 | Low(p[i + 1])];
                if (cand == null) continue;
                foreach (int w in cand)
                {
                    byte[] x = words[w].Value;
                    if (i + x.Length > buf.Length) continue;
                    int j = 2;
                    while (j < x.Length && Low(p[i + j]) == x[j]) j++;
                    if (j == x.Length) res.Add(words[w].Key);
                }
            }
            return res;
        }
    }

    // Недавние программы, их соседи по папке, рабочий стол и загрузки.
    class ContentCheck : ICheck
    {
        public string Name { get { return "Файлы, похожие на читы"; } }
        static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

        public void Run(ScanContext c)
        {
            Dictionary<string, DateTime> files = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
            foreach (string r in c.Recent)
            {
                string dir = Path.GetDirectoryName(r);
                Put(files, r);
                try
                {
                    string[] near = Directory.GetFiles(dir);
                    if (near.Length <= 60) foreach (string n in near) Put(files, n);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            Walk(files, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), 3);
            Walk(files, Path.Combine(home, "Downloads"), 3);
            files.Remove(Process.GetCurrentProcess().MainModule.FileName);

            Stopwatch sw = Stopwatch.StartNew();
            object gate = new object();
            int skipped = 0;
            System.Threading.Tasks.ParallelOptions o = new System.Threading.Tasks.ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(3, Environment.ProcessorCount / 2)) };
            // Сначала DLL и jar, затем самые новые программы.
            string[] order = files.OrderBy(x => x.Key.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? 1 : 0).ThenByDescending(x => x.Value).Select(x => x.Key).ToArray();
            System.Threading.Tasks.Parallel.ForEach(System.Collections.Concurrent.Partitioner.Create(order, true), o, delegate (string f)
            {
                if (sw.Elapsed > Limit) { System.Threading.Interlocked.Increment(ref skipped); return; }
                Finding x = f.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ? ModsCheck.JudgeLoose(c, f) : Content.Judge(f, c.Words);
                if (x != null) lock (gate) c.Findings.Add(x);
            });
            if (skipped > 0) c.Notes.Add("На рабочем столе и в загрузках не хватило времени на файлы: " + skipped + ".");
        }

        static void Put(Dictionary<string, DateTime> files, string f)
        {
            string e = Path.GetExtension(f).ToLowerInvariant();
            if (e == ".exe" || e == ".dll" || e == ".jar") files[f] = File.GetLastWriteTimeUtc(f);
        }

        static void Walk(Dictionary<string, DateTime> files, string dir, int depth)
        {
            try
            {
                foreach (string f in Directory.GetFiles(dir)) if (files.Count < 1500) Put(files, f);
                if (depth > 0)
                    foreach (string d in Directory.GetDirectories(dir))
                        if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) == 0) Walk(files, d, depth - 1);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    class TraceCheck : ICheck
    {
        public string Name { get { return "Папки известных читов"; } }

        public static bool InKnownFolder(WordList words, string path)
        {
            return words.Folders.Any(f => path.StartsWith(Environment.ExpandEnvironmentVariables(f) + "\\", StringComparison.OrdinalIgnoreCase));
        }

        public void Run(ScanContext c)
        {
            foreach (string raw in c.Words.Folders)
            {
                string p = Environment.ExpandEnvironmentVariables(raw);
                bool dir = Directory.Exists(p);
                if (!dir && !File.Exists(p)) continue;
                c.Add(Severity.High, "Файлы", "Остались файлы известного чита: " + Paths.SafeName(p), "Чит создаёт их при запуске. Они остаются, даже если сам чит удалили.",
                    p, dir ? Directory.GetLastWriteTime(p) : File.GetLastWriteTime(p));
            }
        }
    }
}
