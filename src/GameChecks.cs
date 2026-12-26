using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace LarpCheck
{
    class ProcessCheck : ICheck
    {
        public string Name { get { return "Запущенные процессы"; } }

        // pid = 0: все процессы.
        public static List<ProcInfo> Query(int pid)
        {
            List<ProcInfo> res = new List<ProcInfo>();
            using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate FROM Win32_Process" + (pid > 0 ? " WHERE ProcessId=" + pid : "")))
            foreach (ManagementObject o in s.Get())
            {
                ProcInfo p = new ProcInfo();
                p.Pid = Convert.ToInt32(o["ProcessId"]);
                p.ParentPid = Convert.ToInt32(o["ParentProcessId"]);
                p.Name = (string)o["Name"] ?? "";
                p.Path = (string)o["ExecutablePath"] ?? "";
                p.CommandLine = (string)o["CommandLine"] ?? "";
                string d = o["CreationDate"] as string;
                if (d != null) p.Start = ManagementDateTimeConverter.ToDateTime(d);
                if (p.Path.Length == 0 && p.Pid > 4) p.Path = Native.ProcessPath(p.Pid);
                res.Add(p);
            }
            return res;
        }

        public void Run(ScanContext c)
        {
            c.Processes = Query(0);

            int self = Process.GetCurrentProcess().Id;
            foreach (ProcInfo p in c.Processes)
            {
                if (p.Pid == self || p.Pid <= 4) continue;
                string n = p.Name.ToLowerInvariant();
                bool java = n == "javaw.exe" || n == "java.exe";
                // Лаунчер мог переименовать java, поэтому смотрим ещё и на jvm.dll.
                if (!java && !Paths.InWindows(p.Path))
                    java = Native.Modules(p.Pid).Any(m => m.EndsWith("\\jvm.dll", StringComparison.OrdinalIgnoreCase));
                if (java) c.Java.Add(p);
            }

            List<ProcInfo> game = c.Java.Where(IsGame).ToList();
            if (game.Count > 0) c.Java = game;
            if (c.Java.Count == 0)
            {
                c.Add(Severity.Medium, "Игра", "Minecraft не запущен",
                    "Память и DLL игры проверить нельзя. Если игрок только что был на сервере, значит он закрыл игру или играл с другого ПК.", null, null);
                return;
            }
            c.GameStart = c.Java.Where(p => p.Start.HasValue).Select(p => p.Start).Min();
            foreach (ProcInfo p in c.Java)
                c.Add(Severity.Info, "Игра", "Игра запущена: " + p.Name + " (PID " + p.Pid + ")",
                    "Сравните время запуска с временем входа на сервер. Если игрок вошёл раньше, чем запустился этот процесс, играли не отсюда.", p.Path, p.Start);
            if (c.Java.Count > 1)
                c.Add(Severity.Low, "Игра", "Запущено несколько процессов Java: " + c.Java.Count, "Уточните, какой из них играет на сервере.", null, null);
        }

#if TESTMODE
        // Тесты смотрят только на свои процессы: на ПК в это время может идти настоящая игра.
        static readonly string Parent = Environment.GetEnvironmentVariable("LARPCHECK_PARENT") ?? "";
#endif

        // Значение одного аргумента игры. Вся строка наружу не отдаётся: в ней ключ сессии игрока.
        public static string Arg(ProcInfo p, string name)
        {
            Match m = Regex.Match(p.CommandLine, "--" + name + "(?:=|\\s+|\"\\s+\")(?:\"([^\"]+)\"|([^\\s\"]+))", RegexOptions.IgnoreCase);
            return m.Success ? m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value : "";
        }

        public static bool IsGame(ProcInfo p)
        {
#if TESTMODE
            if (Parent.Length > 0 && Parent != p.ParentPid.ToString()) return false;
#endif
            // Некоторые лаунчеры не показывают аргументы, тогда игру выдают её библиотеки.
            if (Native.Modules(p.Pid).Any(m => Paths.SafeName(m).StartsWith("glfw", StringComparison.OrdinalIgnoreCase) || Paths.SafeName(m).StartsWith("lwjgl", StringComparison.OrdinalIgnoreCase))) return true;
            string s = p.CommandLine.ToLowerInvariant();
            return s.Contains("--gamedir") || s.Contains("net.minecraft") || s.Contains("--assetsdir") || s.Contains("knotclient") || s.Contains("modlauncher");
        }
    }

    class JavaArgsCheck : ICheck
    {
        public string Name { get { return "Аргументы запуска Java"; } }

        static readonly Regex Suspicious = new Regex(
            "(\"-(?:javaagent|agentpath|agentlib|Xbootclasspath)[^\"]*\")|(-(?:javaagent|agentpath|agentlib|Xbootclasspath)(?:\"[^\"]*\"|[^\\s\"])*)",
            RegexOptions.IgnoreCase);

        public void Run(ScanContext c)
        {
            foreach (ProcInfo p in c.Java)
            {
                foreach (Match m in Suspicious.Matches(p.CommandLine))
                {
                    string arg = m.Value.Trim('"');
                    // authlib-injector используют лаунчеры с собственной авторизацией.
                    bool known = arg.IndexOf("authlib", StringComparison.OrdinalIgnoreCase) >= 0;
                    c.Add(known ? Severity.Low : Severity.Medium, "Игра", "Игра запущена с подключённым агентом или подменой классов",
                        known ? "Похоже на авторизацию лаунчера, но файл стоит проверить." : "Так код попадает в игру до её старта. Спросите, какой лаунчер это добавил, и проверьте файл.", arg, p.Start);
                }
                if (Regex.IsMatch(p.CommandLine, "DisableAttachMechanism", RegexOptions.IgnoreCase))
                    c.Add(Severity.Low, "Игра", "Отключено подключение диагностики к Java", "Некоторые лаунчеры делают это сами, но так же прячутся читы.", p.Path, p.Start);
            }
            foreach (string v in new[] { "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS" })
            foreach (EnvironmentVariableTarget t in new[] { EnvironmentVariableTarget.User, EnvironmentVariableTarget.Machine })
            {
                string val = Environment.GetEnvironmentVariable(v, t);
                if (string.IsNullOrEmpty(val)) continue;
                bool agent = val.IndexOf("agent", StringComparison.OrdinalIgnoreCase) >= 0;
                c.Add(agent ? Severity.High : Severity.Low, "Игра", "Переменная " + v + " меняет запуск любой Java", val, null, null);
            }
        }
    }

    class ModsCheck : ICheck
    {
        public string Name { get { return "Папка mods"; } }

        public void Run(ScanContext c)
        {
            HashSet<string> dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            dirs.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), ".minecraft", "mods"));
            foreach (ProcInfo p in c.Java)
            {
                string dir = ProcessCheck.Arg(p, "gameDir");
                if (dir.Length == 0) continue;
                try { if (Path.IsPathRooted(dir)) dirs.Add(Path.Combine(dir, "mods")); }
                catch (ArgumentException) { }
            }

            foreach (string dir in dirs.Where(Directory.Exists))
            {
                List<string> clean = new List<string>();
                foreach (string f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
                {
                    string ext = Path.GetExtension(f).ToLowerInvariant();
                    if (ext != ".jar" && ext != ".zip" && ext != ".litemod") continue;
                    if (!ScanJar(c, f)) clean.Add(Path.GetFileName(f) + "   SHA-1 " + Sha1(f));
                }
                if (clean.Count > 0)
                {
                    Finding i = c.Add(Severity.Info, "Моды", "Моды без явных совпадений: " + clean.Count,
                        "Это не значит, что моды чистые: названия внутри могут быть скрыты. Незнакомый мод сверьте по SHA-1 с файлом на Modrinth или CurseForge.", dir, null);
                    i.Items = clean;
                }
            }
        }

        // Ищет в архиве характерные имена. false: архив не открылся.
        static bool Look(ScanContext c, string f, HashSet<string> hits, ref string strong, ref bool server)
        {
            try
            {
                using (ZipArchive z = ZipFile.OpenRead(f))
                foreach (ZipArchiveEntry e in z.Entries)
                {
                    string n = e.FullName.ToLowerInvariant();
                    if (n == "plugin.yml" || n == "paper-plugin.yml" || n == "bungee.yml" || n == "velocity-plugin.json") server = true;
                    if (strong == null) strong = c.Words.MatchStrong(n);
                    if (!n.EndsWith(".class")) continue;
                    foreach (string w in c.Words.Classes) if (n.Contains(w)) hits.Add(w + " → " + e.FullName);
                }
            }
            catch (InvalidDataException) { return false; }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
            return true;
        }

        // jar с рабочего стола или из загрузок. null: ничего подозрительного.
        public static Finding JudgeLoose(ScanContext c, string f)
        {
            HashSet<string> hits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string strong = c.Words.MatchStrong(Path.GetFileName(f));
            bool server = false;
            if (!Look(c, f, hits, ref strong, ref server) || strong == null && hits.Count == 0) return null;
            // В серверном античите тоже есть классы вроде KillAura: он такие читы ловит.
            return new Finding
            {
                Severity = server ? Severity.Low : Severity.High, Category = "Файлы", Path = f, Time = File.GetLastWriteTime(f), Items = hits.Take(20).ToList(),
                Title = (server ? "Плагин сервера с названиями функций читов: " : "Мод с признаками чита: ") + Path.GetFileName(f),
                Detail = server ? "Похоже на античит для сервера, а не на чит." : strong != null ? "Совпало слово: " + strong : "Внутри есть классы с характерными названиями."
            };
        }

        static bool ScanJar(ScanContext c, string f)
        {
            HashSet<string> hits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string strong = c.Words.MatchStrong(Path.GetFileName(f));
            string weak = c.Words.MatchWeak(Path.GetFileName(f));
            bool server = false, broken = !Look(c, f, hits, ref strong, ref server);

            DateTime changed = File.GetLastWriteTime(f);
            if (strong != null || hits.Count > 0)
            {
                Finding x = c.Add(Severity.High, "Моды", "В моде найдены признаки чита", strong != null ? "Совпало слово: " + strong : "Внутри есть классы с характерными названиями.", f, changed);
                x.Items = hits.Take(20).ToList();
                return true;
            }
            if (broken)
            {
                c.Add(Severity.Medium, "Моды", "Файл мода не открывается как архив", "Повреждён, занят другой программой или это не мод.", f, changed);
                return true;
            }
            if (weak != null)
            {
                c.Add(Severity.Medium, "Моды", "Подозрительное название мода", "Совпало слово: " + weak + ". Может быть случайностью.", f, changed);
                return true;
            }
            if (c.GameStart.HasValue && changed > c.GameStart.Value)
            {
                c.Add(Severity.Low, "Моды", "Файл мода изменён после запуска игры", "Мод могли подменить, пока игра работает.", f, changed);
                return true;
            }
            return false;
        }

        static string Sha1(string f)
        {
            try
            {
                using (SHA1 h = SHA1.Create())
                using (FileStream s = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    return BitConverter.ToString(h.ComputeHash(s)).Replace("-", "").ToLowerInvariant();
            }
            catch (IOException) { return "?"; }
        }
    }

    class ModulesCheck : ICheck
    {
        public string Name { get { return "DLL внутри игры"; } }

        static readonly Regex KnownNative = new Regex(
            "^(lwjgl\\w*|glfw\\w*|openal\\w*|jemalloc\\w*|jna\\d*|jnidispatch|netty\\w*|sapiwrapper\\w*|jinput\\w*|libtext2speech|text2speech\\w*|freetype\\w*|tinyfd\\w*|zstd\\w*|libzstd\\w*|sqlite\\w*|discord-rpc)",
            RegexOptions.IgnoreCase);

        public void Run(ScanContext c)
        {
            foreach (ProcInfo p in c.Java)
            {
                List<string> mods = Native.Modules(p.Pid);
                if (mods.Count == 0)
                {
                    c.Notes.Add("Не удалось прочитать список DLL процесса " + p.Name + " (PID " + p.Pid + ").");
                    continue;
                }
                string javaHome = "";
                try { javaHome = Path.GetDirectoryName(Path.GetDirectoryName(p.Path)) ?? ""; } catch (ArgumentException) { }
                List<string> natives = new List<string>();
                Sig.Warm(mods);
                foreach (string m in mods.Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if (string.Equals(m, p.Path, StringComparison.OrdinalIgnoreCase)) continue;
                    string word = c.Words.MatchStrong(Paths.SafeName(m));
                    SigResult s = Sig.Check(m);
                    if (word != null)
                        c.Add(Severity.High, "Игра", "В игру загружена DLL с названием из списка", "Совпало слово: " + word + "; " + s.Text, m, null);
                    else if (s.State == SigState.Tampered)
                        c.Add(Severity.High, "Игра", "В игру загружена изменённая DLL", s.Text, m, null);
                    else if (!s.Good)
                    {
                        if (TraceCheck.InKnownFolder(c.Words, m))
                        {
                            c.Add(Severity.High, "Игра", "В игру загружена DLL из папки известного чита: " + Paths.SafeName(m), s.Text, m, null);
                            continue;
                        }
                        Finding cheat = Content.Judge(m, c.Words);
                        if (cheat != null)
                        {
                            c.Add(Severity.High, "Игра", "В игру загружена DLL чита: " + Paths.SafeName(m), cheat.Detail, m, null).Items = cheat.Items;
                            continue;
                        }
                        // Библиотеки игры тоже не подписаны, но лежат рядом с Java или имеют известные имена.
                        bool inHome = javaHome.Length > 3 && m.StartsWith(javaHome + "\\bin\\", StringComparison.OrdinalIgnoreCase);
                        // Кэш .NET: создаёт сама Windows, подписи там не бывает.
                        if (Paths.InWindows(m) && m.IndexOf("\\assembly\\NativeImages", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                        if (inHome || KnownNative.IsMatch(Paths.SafeName(m))) natives.Add(m);
                        else c.Add(Severity.Medium, "Игра", "В игру загружена неизвестная DLL: " + Paths.SafeName(m),
                                 s.Text + ". Её мог загрузить мод или оверлей. Проверьте, откуда файл.", m, null);
                    }
                }
                if (natives.Count > 0)
                {
                    Finding f = c.Add(Severity.Info, "Игра", "Неподписанные библиотеки с обычными для Minecraft именами: " + natives.Count,
                        "Обычно это нормально. Имя можно подделать, поэтому посмотрите на папки.", null, null);
                    f.Items = natives;
                }
            }
        }
    }

    // Ищет в памяти игры: 1) DLL, загруженные в обход Windows; 2) пути классов с названиями функций читов.
    class MemoryCheck : ICheck
    {
        public string Name { get { return "Память игры"; } }
        const int Chunk = 4 * 1024 * 1024, Overlap = 256;
        static readonly TimeSpan Limit = TimeSpan.FromSeconds(120);

        // false: только скрытые DLL, без чтения всей памяти. Нужен для частых проверок при наблюдении.
        public bool Deep = true;
        // Сколько потоков читают память. При наблюдении один, чтобы игра не подтормаживала.
        public int Threads = Math.Max(1, Math.Min(3, Environment.ProcessorCount / 2));

        class Alloc { public bool Exec; public bool Pe; public long Size; }

        public void Run(ScanContext c)
        {
            foreach (ProcInfo p in c.Java)
            {
                IntPtr h = Native.OpenProcess(Native.PROCESS_VM_READ | Native.PROCESS_QUERY_INFORMATION, false, p.Pid);
                if (h == IntPtr.Zero)
                {
                    c.Notes.Add("Нет доступа к памяти " + p.Name + " (PID " + p.Pid + "), код " + Marshal.GetLastWin32Error() + ".");
                    continue;
                }
                try { ScanProcess(c, p, h); }
                finally { Native.CloseHandle(h); }
            }
        }

        void ScanProcess(ScanContext c, ProcInfo p, IntPtr h)
        {
            Searcher search = new Searcher(c.Words.Classes);
            Dictionary<string, int> hits = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            Dictionary<long, Alloc> allocs = new Dictionary<long, Alloc>();
            List<KeyValuePair<long, int>> parts = new List<KeyValuePair<long, int>>();
            Stopwatch sw = Stopwatch.StartNew();
            long addr = 0, scanned = 0, shown = 0;
            bool cut = false;
            Native.MEMORY_BASIC_INFORMATION m;
            IntPtr size = new IntPtr(Marshal.SizeOf(typeof(Native.MEMORY_BASIC_INFORMATION)));

            while (Native.VirtualQueryEx(h, new IntPtr(addr), out m, size) != IntPtr.Zero)
            {
                long b = m.BaseAddress.ToInt64(), len = m.RegionSize.ToInt64();
                bool readable = m.State == 0x1000 && (m.Protect & 0x101) == 0 && m.Protect != 0;
                if (readable && m.Type != 0x1000000)
                {
                    long ab = m.AllocationBase.ToInt64();
                    Alloc a;
                    if (!allocs.TryGetValue(ab, out a))
                    {
                        a = new Alloc();
                        a.Pe = b == ab && IsPe(h, ab);
                        allocs[ab] = a;
                    }
                    a.Size += len;
                    if ((m.Protect & 0xF0) != 0) a.Exec = true;

                    if (Deep && m.Type == 0x20000)
                        for (long off = 0; off < len; off += Chunk - Overlap)
                            parts.Add(new KeyValuePair<long, int>(b + off, (int)Math.Min(Chunk, len - off)));
                }
                long next = b + len;
                if (next <= addr) break;
                addr = next;
            }

            object gate = new object();
            ParallelOptions o = new ParallelOptions { MaxDegreeOfParallelism = Threads };
            Parallel.ForEach(Partitioner.Create(parts, true), o, delegate { return new byte[Chunk]; }, delegate (KeyValuePair<long, int> part, ParallelLoopState state, byte[] buf)
            {
                if (sw.Elapsed > Limit) { cut = true; state.Stop(); return buf; }
                IntPtr got;
                if (!Native.ReadProcessMemory(h, new IntPtr(part.Key), buf, new IntPtr(part.Value), out got)) return buf;
                Dictionary<string, int> found = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                search.Scan(buf, got.ToInt32(), found);
                lock (gate)
                {
                    foreach (string x in found.Keys) if (hits.Count < 500) hits[x] = 1;
                    scanned += got.ToInt64();
                    if (sw.ElapsedMilliseconds - shown > 500) { shown = sw.ElapsedMilliseconds; c.Progress("Память игры: " + (scanned >> 20) + " МБ"); }
                }
                return buf;
            }, delegate { });

            foreach (KeyValuePair<long, Alloc> kv in allocs.Where(x => x.Value.Pe && x.Value.Exec))
                c.Add(Severity.High, "Игра", "В памяти игры есть скрытая DLL",
                    "Исполняемый модуль размером " + (kv.Value.Size >> 10) + " КБ загружен в обход Windows, файла за ним нет. Так работают инжекторы, реже защита или оверлеи.",
                    "адрес 0x" + kv.Key.ToString("X"), null);
            if (hits.Count > 0)
            {
                Finding f = c.Add(Severity.High, "Игра", "В памяти игры есть классы с названиями функций читов",
                    "Найдены имена классов Java или C++. Обычное сообщение в чате так не выглядит, но посмотрите на названия сами.", p.Path, null);
                f.Items = hits.Keys.OrderBy(x => x).Take(40).ToList();
            }
            if (Deep) c.Add(Severity.Info, "Игра", "Память игры просмотрена: " + (scanned >> 20) + " МБ за " + sw.Elapsed.TotalSeconds.ToString("0.0") + " с",
                cut ? "Проверка остановлена через " + (int)Limit.TotalSeconds + " секунд, часть памяти не просмотрена." : "Чит со скрытыми (обфусцированными) названиями этот поиск не увидит.", null, null);
        }

        static bool IsPe(IntPtr h, long at)
        {
            byte[] b = new byte[4096];
            IntPtr got;
            if (!Native.ReadProcessMemory(h, new IntPtr(at), b, new IntPtr(b.Length), out got) || got.ToInt32() < 512) return false;
            if (b[0] != 'M' || b[1] != 'Z') return false;
            int pe = BitConverter.ToInt32(b, 0x3C);
            return pe > 0 && pe < b.Length - 4 && b[pe] == 'P' && b[pe + 1] == 'E' && b[pe + 2] == 0 && b[pe + 3] == 0;
        }
    }

    unsafe class Searcher
    {
        readonly byte[][] words;
        readonly List<int>[] byPair = new List<int>[65536];
        readonly byte[] lower = new byte[256];
        // Пары байтов, с которых может начинаться слово. Отсеивает почти всю память одним сравнением.
        readonly bool[] first = new bool[65536];

        public Searcher(List<string> list)
        {
            for (int i = 0; i < 256; i++) lower[i] = (byte)(i >= 'A' && i <= 'Z' ? i + 32 : i);
            words = list.Select(x => Encoding.ASCII.GetBytes(x)).ToArray();
            for (int i = 0; i < words.Length; i++)
            {
                int k = words[i][0] << 8 | words[i][1];
                if (byPair[k] == null) byPair[k] = new List<int>();
                byPair[k].Add(i);
            }
            for (int a = 0; a < 256; a++) for (int b = 0; b < 256; b++) first[a | b << 8] = byPair[lower[a] << 8 | lower[b]] != null;
        }

        public void Scan(byte[] buf, int len, Dictionary<string, int> hits)
        {
            fixed (byte* p = buf)
            fixed (byte* lo = lower)
            fixed (bool* f = first)
            for (int i = 0; i < len - 1; i++)
            {
                if (!f[*(ushort*)(p + i)]) continue;
                List<int> cand = byPair[lo[p[i]] << 8 | lo[p[i + 1]]];
                if (cand == null) continue;
                foreach (int w in cand)
                {
                    byte[] word = words[w];
                    if (i + word.Length > len) continue;
                    int j = 2;
                    while (j < word.Length && lo[p[i + j]] == word[j]) j++;
                    if (j < word.Length) continue;
                    string path = ClassPath(p, len, i, word.Length) ?? CppName(p, len, i, word.Length);
                    if (path == null) continue;
                    int n;
                    hits.TryGetValue(path, out n);
                    if (hits.Count < 500) hits[path] = n + 1;
                }
            }
        }

        public const string Cpp = "C++ ";

        // Компилятор C++ оставляет имена классов в виде .?AVTriggerBot@@ - в чате такого не бывает.
        static string CppName(byte* p, int len, int at, int wlen)
        {
            int s = at, e = at + wlen;
            while (s > 0 && at - s < 80 && Ident(p[s - 1]) && p[s - 1] != '.' && p[s - 1] != '/') s--;
            if (s < 2 || p[s - 1] != '?' || p[s - 2] != '.' || p[s] != 'A' || (p[s + 1] != 'V' && p[s + 1] != 'U') || at < s + 2) return null;
            while (e < len && e - at < 80 && Ident(p[e])) e++;
            return Cpp + new string((sbyte*)p, s + 2, e - s - 2);
        }

        static bool Ident(byte b)
        {
            return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '$' || b == '/' || b == '.' || b == '-';
        }

        // Принимает только вид a/b/KillAura: так Java хранит имена классов. Ссылки, команды и файлы отсекаются.
        static string ClassPath(byte* p, int len, int at, int wlen)
        {
            int s = at, e = at + wlen;
            while (s > 0 && at - s < 160 && Ident(p[s - 1])) s--;
            while (e < len && e - at < 160 && Ident(p[e])) e++;
            string t = new string((sbyte*)p, s, e - s);
            if (t.IndexOf('.') >= 0 || t.IndexOf('-') >= 0 || t.Contains("//")) return null;
            if (t[0] == '/') return null;
            // Дескриптор типа выглядит как La/b/C; и это тоже имя класса.
            if (t.Count(x => x == '/') < 2 || t[t.Length - 1] == '/') return null;
            return t;
        }
    }

    class HandleCheck : ICheck
    {
        public string Name { get { return "Кто имеет доступ к памяти игры"; } }

        public void Run(ScanContext c)
        {
            if (c.Java.Count == 0) return;
            int self = Process.GetCurrentProcess().Id;
            IntPtr probe = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED, false, self);
            int size = 8 << 20, need;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                int st;
                while ((st = Native.NtQuerySystemInformation(64, buf, size, out need)) == unchecked((int)0xC0000004))
                {
                    size = Math.Max(size * 2, need + (1 << 20));
                    Marshal.FreeHGlobal(buf);
                    buf = IntPtr.Zero;
                    buf = Marshal.AllocHGlobal(size);
                }
                if (st != 0) throw new InvalidOperationException("код 0x" + st.ToString("X8"));
                long count = Marshal.ReadInt64(buf);
                int type = -1;
                for (long i = 0; i < count && type < 0; i++)
                {
                    IntPtr e = new IntPtr(buf.ToInt64() + 16 + i * 40);
                    if (Marshal.ReadInt64(e, 8) == self && Marshal.ReadInt64(e, 16) == probe.ToInt64()) type = (ushort)Marshal.ReadInt16(e, 30);
                }
                if (type < 0) throw new InvalidOperationException("не определён тип объекта");

                Dictionary<int, ProcInfo> java = c.Java.ToDictionary(x => x.Pid);
                Dictionary<int, IntPtr> owners = new Dictionary<int, IntPtr>();
                Dictionary<long, uint> access = new Dictionary<long, uint>();
                for (long i = 0; i < count; i++)
                {
                    IntPtr e = new IntPtr(buf.ToInt64() + 16 + i * 40);
                    if ((ushort)Marshal.ReadInt16(e, 30) != type) continue;
                    int owner = (int)Marshal.ReadInt64(e, 8);
                    uint mask = (uint)Marshal.ReadInt32(e, 24);
                    if (owner == self || owner <= 4 || (mask & 0x3A) == 0) continue;
                    IntPtr op;
                    if (!owners.TryGetValue(owner, out op))
                        owners[owner] = op = Native.OpenProcess(Native.PROCESS_DUP_HANDLE, false, owner);
                    if (op == IntPtr.Zero) continue;
                    IntPtr dup;
                    if (!Native.DuplicateHandle(op, new IntPtr(Marshal.ReadInt64(e, 16)), Native.GetCurrentProcess(), out dup, Native.PROCESS_QUERY_LIMITED, false, 0)) continue;
                    int target = Native.GetProcessId(dup);
                    Native.CloseHandle(dup);
                    if (target == owner || !java.ContainsKey(target)) continue;
                    long key = (long)owner << 32 | (uint)target;
                    uint old;
                    access.TryGetValue(key, out old);
                    access[key] = old | mask;
                }
                foreach (IntPtr h in owners.Values) if (h != IntPtr.Zero) Native.CloseHandle(h);
                Report(c, java, access);
            }
            finally
            {
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
                Native.CloseHandle(probe);
            }
        }

        static void Report(ScanContext c, Dictionary<int, ProcInfo> java, Dictionary<long, uint> access)
        {
            List<string> normal = new List<string>();
            foreach (KeyValuePair<long, uint> kv in access)
            {
                int owner = (int)(kv.Key >> 32), target = (int)(kv.Key & 0xFFFFFFFF);
                ProcInfo o = c.Processes.FirstOrDefault(x => x.Pid == owner);
                string path = o != null ? o.Path : Native.ProcessPath(owner);
                SigResult s = Sig.Check(path);
                bool write = (kv.Value & 0x2A) != 0;
                string what = write ? "может менять память игры" : "может читать память игры";
                if (s.Good) { normal.Add(Paths.SafeName(path) + ": " + what + ", " + s.Text); continue; }
                bool parent = java[target].ParentPid == owner;
                c.Add(parent ? Severity.Low : Severity.High, "Доступ к игре", "Программа " + what + ": " + Paths.SafeName(path),
                    s.Text + (parent ? ". Она же запустила игру, скорее всего это лаунчер." : ". Так работают внешние читы: ESP, аим, триггербот."), path, o != null ? o.Start : null);
            }
            if (normal.Count > 0)
            {
                Finding f = c.Add(Severity.Info, "Доступ к игре", "Подписанные программы с доступом к игре: " + normal.Count, "Обычно это Windows, антивирус, Discord или драйвер видеокарты.", null, null);
                f.Items = normal.Distinct().ToList();
            }
        }
    }
}
