using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace LarpCheck
{
    class ExecRecord
    {
        public string Path;
        public DateTime? Last;
        public bool Detached;
        public HashSet<string> Sources = new HashSet<string>();
    }

    // Собирает недавние запуски из BAM, Prefetch, UserAssist и списка процессов и оставляет подозрительные.
    class ExecutionCheck : ICheck
    {
        public string Name { get { return "Недавно запущенные программы"; } }
        const int Days = 7;
        readonly Dictionary<string, ExecRecord> recs = new Dictionary<string, ExecRecord>(StringComparer.OrdinalIgnoreCase);

        // Имя файла → кто должен был его подписать.
        static readonly Dictionary<string, string[]> Expected = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            { "steam.exe", new[] { "Valve" } }, { "steamwebhelper.exe", new[] { "Valve" } }, { "steamservice.exe", new[] { "Valve" } },
            { "epicgameslauncher.exe", new[] { "Epic Games" } }, { "epicwebhelper.exe", new[] { "Epic Games" } },
            { "discord.exe", new[] { "Discord" } }, { "chrome.exe", new[] { "Google" } }, { "msedge.exe", new[] { "Microsoft" } },
            { "firefox.exe", new[] { "Mozilla" } }, { "browser.exe", new[] { "YANDEX", "Yandex" } }, { "telegram.exe", new[] { "Telegram" } },
            { "obs64.exe", new[] { "OBS", "Hugh Bailey" } }, { "anydesk.exe", new[] { "AnyDesk", "philandro" } },
            { "explorer.exe", new[] { "Microsoft", "каталог Windows" } }, { "svchost.exe", new[] { "Microsoft", "каталог Windows" } },
            { "taskmgr.exe", new[] { "Microsoft", "каталог Windows" } }, { "dllhost.exe", new[] { "Microsoft", "каталог Windows" } },
            { "runtimebroker.exe", new[] { "Microsoft", "каталог Windows" } }, { "conhost.exe", new[] { "Microsoft", "каталог Windows" } },
            { "csrss.exe", new[] { "Microsoft", "каталог Windows" } }, { "rundll32.exe", new[] { "Microsoft", "каталог Windows" } }
        };

        public void Run(ScanContext c)
        {
            foreach (ProcInfo p in c.Processes) if (p.Path.Length > 0) Add(p.Path, p.Start, "работает сейчас", false);
            if (c.IsAdmin) Try(c, "BAM", ReadBam);
            Try(c, "UserAssist", ReadUserAssist);
            if (c.IsAdmin) Try(c, "Prefetch", delegate { ReadPrefetch(c); });

            string self = Process.GetCurrentProcess().MainModule.FileName;
            DateTime from = c.Now.AddDays(-Days);
            int total = 0, quiet = 0;
            List<ExecRecord> recent = recs.Values.Where(x => !x.Last.HasValue || x.Last.Value > from).OrderByDescending(x => x.Last).ToList();
            Sig.Warm(recent.Where(x => x.Path.Length > 2 && x.Path[1] == ':').Select(x => x.Path));
            foreach (ExecRecord r in recent)
            {
                if (string.Equals(r.Path, self, StringComparison.OrdinalIgnoreCase)) continue;
                total++;
                if (!Judge(c, r)) quiet++;
                if (r.Path.Length > 2 && r.Path[1] == ':' && Paths.IsLoose(r.Path) && File.Exists(r.Path)) c.Recent.Add(r.Path);
            }
            c.Add(Severity.Info, "Запуски", "Проверено программ за " + Days + " дней: " + total, "Без замечаний: " + quiet + ". Их список в отчёт не попадает, чтобы не раскрывать лишнее.", null, null);
        }

        void Try(ScanContext c, string what, Action a)
        {
            try { a(); }
            catch (Exception e) { c.Notes.Add("Источник " + what + " прочитать не удалось: " + e.Message); }
        }

        void Add(string raw, DateTime? t, string source, bool detachedHint)
        {
            bool detached;
            string p = Volumes.Resolve(raw, out detached);
            ExecRecord r;
            if (!recs.TryGetValue(p, out r)) recs[p] = r = new ExecRecord { Path = p };
            r.Detached |= detached | detachedHint;
            r.Sources.Add(source);
            if (t.HasValue && (!r.Last.HasValue || t > r.Last)) r.Last = t;
        }

        public static bool Judge(ScanContext c, ExecRecord r)
        {
            string name = Paths.SafeName(r.Path);
            string src = "Источник: " + string.Join(", ", r.Sources) + ". ";
            bool inWindow = r.Last.HasValue && r.Last.Value >= c.WindowStart;

            string word = c.Words.MatchStrong(r.Path);
            if (word != null)
            {
                c.Add(Severity.High, "Запуски", "Запускалась программа с названием из списка: " + name, src + "Совпало слово: " + word, r.Path, r.Last);
                return true;
            }
            if (r.Detached)
            {
                c.Add(inWindow ? Severity.High : Severity.Low, "Запуски", "Запуск с диска, которого сейчас нет: " + name,
                    src + "Похоже на вынутую флешку или отключённый диск. Попросите подключить его обратно.", r.Path, r.Last);
                return true;
            }

            // Псевдонимы Store-приложений и записи без полного пути проверить нельзя.
            if (r.Path.Length < 3 || r.Path[1] != ':') return false;
            bool exists = File.Exists(r.Path);
            if (!exists && Paths.InWindows(r.Path)) return false;
            if (r.Path.IndexOf("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase) >= 0) return false;

            int score = 0;
            List<string> why = new List<string>();
            if (exists)
            {
                SigResult s = Sig.Check(r.Path);
                string[] expected;
                if (Expected.TryGetValue(name, out expected) && s.State != SigState.Unknown && (!s.Good || !expected.Any(x => s.Signer.IndexOf(x, StringComparison.OrdinalIgnoreCase) >= 0)))
                {
                    c.Add(Severity.High, "Запуски", "Программа выдаёт себя за другую: " + name, src + "Ожидалась подпись " + expected[0] + ", а на деле " + s.Text + ".", r.Path, r.Last);
                    return true;
                }
                if (s.State == SigState.Tampered)
                {
                    c.Add(Severity.High, "Запуски", "Запускался изменённый файл: " + name, src + s.Text, r.Path, r.Last);
                    return true;
                }
                if (s.State == SigState.Unsigned || s.State == SigState.Untrusted) { score++; why.Add(s.Text); }
            }
            else { score += 2; why.Add("файл уже удалён или перемещён"); }

            if (score == 0) return false;
            if (Paths.IsLoose(r.Path)) { score++; why.Add("лежит вне обычных папок программ"); }
            if (inWindow) { score++; why.Add(c.GameStart.HasValue ? "запуск рядом с игрой" : "запуск за последние сутки"); }
            string ext = "";
            try { ext = System.IO.Path.GetExtension(r.Path).ToLowerInvariant(); } catch (ArgumentException) { }
            if (ext != ".exe" && ext != ".com" && ext != ".scr" && ext != ".tmp" && ext != ".msi" && ext != ".lnk") { score += 2; why.Add("необычное расширение " + ext); }
            string weak = c.Words.MatchWeak(name);
            if (weak != null) { score += 2; why.Add("слово в названии: " + weak); }
            // Временные файлы установщиков удаляются сами.
            if (!exists && (ext == ".tmp" || r.Path.IndexOf("\\Temp\\is-", StringComparison.OrdinalIgnoreCase) >= 0 || name.IndexOf("setup", StringComparison.OrdinalIgnoreCase) >= 0
                || name.IndexOf("install", StringComparison.OrdinalIgnoreCase) >= 0 || name.IndexOf("update", StringComparison.OrdinalIgnoreCase) >= 0 || name.IndexOf("redist", StringComparison.OrdinalIgnoreCase) >= 0)) { score--; why.Add("похоже на установщик"); }

            if (score < 3) return false;
            Severity sev = score >= 5 ? Severity.High : score == 4 ? Severity.Medium : Severity.Low;
            c.Add(sev, "Запуски", (exists ? "Стоит проверить программу: " : "Запускался удалённый файл: ") + name, src + string.Join("; ", why) + ".", r.Path, r.Last);
            return true;
        }

        void ReadBam()
        {
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"))
            {
                if (k == null) throw new InvalidOperationException("раздел не найден");
                foreach (string sid in k.GetSubKeyNames())
                using (RegistryKey u = k.OpenSubKey(sid))
                {
                    if (u == null) continue;
                    foreach (string v in u.GetValueNames())
                    {
                        byte[] d = u.GetValue(v) as byte[];
                        if (d == null || d.Length < 8 || !v.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase)) continue;
                        DateTime? t = Ft(BitConverter.ToInt64(d, 0));
                        if (t.HasValue) Add(v, t, "BAM", false);
                    }
                }
            }
        }

        void ReadUserAssist()
        {
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"))
            {
                if (k == null) throw new InvalidOperationException("раздел не найден");
                foreach (string g in k.GetSubKeyNames())
                using (RegistryKey u = k.OpenSubKey(g + "\\Count"))
                {
                    if (u == null) continue;
                    foreach (string v in u.GetValueNames())
                    {
                        byte[] d = u.GetValue(v) as byte[];
                        if (d == null || d.Length < 72) continue;
                        DateTime? t = Ft(BitConverter.ToInt64(d, 60));
                        string p = KnownFolder(Rot13(v));
                        if (t.HasValue && p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) Add(p, t, "UserAssist", false);
                    }
                }
            }
        }

        static string Rot13(string s)
        {
            return new string(s.Select(ch => ch >= 'a' && ch <= 'z' ? (char)((ch - 'a' + 13) % 26 + 'a') : ch >= 'A' && ch <= 'Z' ? (char)((ch - 'A' + 13) % 26 + 'A') : ch).ToArray());
        }

        static string KnownFolder(string p)
        {
            Guid id;
            if (p.Length < 38 || p[0] != '{' || !Guid.TryParse(p.Substring(0, 38), out id)) return p;
            IntPtr s;
            if (Native.SHGetKnownFolderPath(id, 0, IntPtr.Zero, out s) != 0) return p;
            string root = Marshal.PtrToStringUni(s);
            Marshal.FreeCoTaskMem(s);
            return root + p.Substring(38);
        }

        void ReadPrefetch(ScanContext c)
        {
            string dir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
            string[] files = Directory.GetFiles(dir, "*.pf");
            int bad = 0;
            foreach (string f in files)
            {
                try
                {
                    if (File.GetLastWriteTime(f) < c.Now.AddDays(-Days)) continue;
                    if (!ParsePf(Unpack(File.ReadAllBytes(f)))) bad++;
                }
                catch (IOException) { bad++; }
                catch (InvalidDataException) { bad++; }
            }
            if (bad > 0) c.Notes.Add("Не разобрано файлов Prefetch: " + bad + ".");
            if (files.Length < 20)
                c.Add(Severity.Medium, "Чистка следов", "В Prefetch очень мало файлов: " + files.Length, "На рабочем ПК их обычно больше сотни. Папку могли очистить, или Windows установлена недавно.", dir, null);
        }

        static byte[] Unpack(byte[] b)
        {
            if (b.Length < 8 || b[0] != 'M' || b[1] != 'A' || b[2] != 'M') return b;
            int size = BitConverter.ToInt32(b, 4);
            if (size <= 0 || size > 64 << 20) throw new InvalidDataException();
            ushort fmt = (ushort)(b[3] & 0x0F);
            uint ws, fs;
            if (Native.RtlGetCompressionWorkSpaceSize(fmt, out ws, out fs) != 0) throw new InvalidDataException();
            int skip = (b[3] & 0x80) != 0 ? 12 : 8;
            byte[] src = new byte[b.Length - skip], dst = new byte[size];
            Buffer.BlockCopy(b, skip, src, 0, src.Length);
            int done;
            if (Native.RtlDecompressBufferEx(fmt, dst, size, src, src.Length, out done, new byte[ws]) != 0) throw new InvalidDataException();
            return dst;
        }

        bool ParsePf(byte[] d)
        {
            if (d.Length < 0x100 || Encoding.ASCII.GetString(d, 4, 4) != "SCCA") return false;
            int ver = BitConverter.ToInt32(d, 0);
            if (ver < 26) return false;
            string name = Encoding.Unicode.GetString(d, 0x10, 60).Split('\0')[0];
            DateTime? t = Ft(BitConverter.ToInt64(d, 0x80));
            int off = BitConverter.ToInt32(d, 0x64), len = BitConverter.ToInt32(d, 0x68);
            if (off < 0 || len < 0 || off + len > d.Length) return false;
            string full = Encoding.Unicode.GetString(d, off, len).Split('\0')
                .FirstOrDefault(x => Paths.SafeName(x).StartsWith(name, StringComparison.OrdinalIgnoreCase));
            if (full != null) Add(full, t, "Prefetch", false);
            return true;
        }

        public static DateTime? Ft(long v)
        {
            if (v < 116444736000000000L) return null; // раньше 1970 года: пустое значение
            try { return DateTime.FromFileTime(v); } catch (ArgumentOutOfRangeException) { return null; }
        }
    }

    // Журнал NTFS: какие exe, dll и jar удаляли или переименовывали.
    class UsnCheck : ICheck
    {
        public string Name { get { return "Удалённые и переименованные файлы"; } }
        static readonly string[] Ext = { ".exe", ".dll", ".jar", ".sys", ".pf" };

        class Rec { public string Name; public ulong Parent; public DateTime Time; public string NewName; }

        public void Run(ScanContext c)
        {
            if (!c.IsAdmin) return;
            foreach (DriveInfo d in DriveInfo.GetDrives().Where(x => x.IsReady && x.DriveFormat == "NTFS"))
            {
                try { ScanDrive(c, d.Name.Substring(0, 2)); }
                catch (Exception e) { c.Notes.Add("Журнал USN диска " + d.Name + " не прочитан: " + e.Message); }
            }
        }

        static void ScanDrive(ScanContext c, string drive)
        {
            using (SafeFileHandle vol = Native.CreateFile("\\\\.\\" + drive, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (vol.IsInvalid) throw new IOException("нет доступа к тому");
                byte[] q = new byte[80];
                int ret;
                if (!Native.DeviceIoControl(vol, 0x000900f4, null, 0, q, q.Length, out ret, IntPtr.Zero))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == 1179 || err == 1178)
                        c.Add(drive.StartsWith("C", StringComparison.OrdinalIgnoreCase) ? Severity.High : Severity.Info, "Чистка следов", "Журнал USN на диске " + drive + " отключён или удаляется",
                            "На системном диске он по умолчанию включён. Отключают его, чтобы скрыть удаление файлов.", null, null);
                    else throw new IOException("код " + err);
                    return;
                }
                long id = BitConverter.ToInt64(q, 0), first = BitConverter.ToInt64(q, 8), next = BitConverter.ToInt64(q, 16);
                DateTime? born = ExecutionCheck.Ft(id);
                if (born.HasValue && born.Value > c.Now.AddDays(-3) && born.Value < c.Now)
                    c.Add(Severity.Medium, "Чистка следов", "Журнал USN на диске " + drive + " создан недавно", "Старый журнал могли стереть. Так же бывает после установки Windows или форматирования диска.", null, born);

                List<Rec> deleted = new List<Rec>(), renamed = new List<Rec>();
                Dictionary<ulong, Rec> pending = new Dictionary<ulong, Rec>();
                DateTime from = c.WindowStart;
                byte[] inp = new byte[40], outp = new byte[1 << 20];
                Buffer.BlockCopy(BitConverter.GetBytes(0x3200u), 0, inp, 8, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(id), 0, inp, 32, 8);
                long pos = first;
                while (pos < next)
                {
                    Buffer.BlockCopy(BitConverter.GetBytes(pos), 0, inp, 0, 8);
                    if (!Native.DeviceIoControl(vol, 0x000900bb, inp, inp.Length, outp, outp.Length, out ret, IntPtr.Zero)) throw new IOException("код " + Marshal.GetLastWin32Error());
                    if (ret <= 8) break;
                    long np = BitConverter.ToInt64(outp, 0);
                    for (int o = 8; o + 60 <= ret; )
                    {
                        int len = BitConverter.ToInt32(outp, o);
                        if (len < 60 || o + len > ret) break;
                        if (BitConverter.ToInt16(outp, o + 4) == 2) Take(outp, o, from, deleted, renamed, pending);
                        o += len;
                    }
                    if (np <= pos) break;
                    pos = np;
                }
                Report(c, vol, drive, deleted, renamed);
            }
        }

        static void Take(byte[] b, int o, DateTime from, List<Rec> deleted, List<Rec> renamed, Dictionary<ulong, Rec> pending)
        {
            DateTime t = DateTime.FromFileTime(BitConverter.ToInt64(b, o + 32));
            if (t < from) return;
            uint reason = BitConverter.ToUInt32(b, o + 40);
            ulong frn = BitConverter.ToUInt64(b, o + 8);
            string name = Encoding.Unicode.GetString(b, o + BitConverter.ToInt16(b, o + 58), BitConverter.ToInt16(b, o + 56));
            bool mine = Ext.Any(x => name.EndsWith(x, StringComparison.OrdinalIgnoreCase));
            Rec r = new Rec { Name = name, Parent = BitConverter.ToUInt64(b, o + 16), Time = t };
            if ((reason & 0x200) != 0) { if (mine) deleted.Add(r); }
            else if ((reason & 0x2000) != 0)
            {
                Rec old;
                if (pending.TryGetValue(frn, out old))
                {
                    pending.Remove(frn);
                    if (!string.Equals(old.Name, name, StringComparison.OrdinalIgnoreCase)) { old.NewName = name; renamed.Add(old); }
                }
            }
            else if ((reason & 0x1000) != 0 && mine) pending[frn] = r;
        }

        static void Report(ScanContext c, SafeFileHandle vol, string drive, List<Rec> deleted, List<Rec> renamed)
        {
            Dictionary<ulong, string> dirs = new Dictionary<ulong, string>();
            Func<ulong, string> dir = delegate (ulong id)
            {
                string s;
                if (!dirs.TryGetValue(id, out s)) dirs[id] = s = DirPath(vol, id);
                return s;
            };

            List<Rec> pf = deleted.Where(x => x.Name.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)).ToList();
            if (pf.Count > 0)
            {
                Finding f = c.Add(pf.Count >= 30 ? Severity.Medium : Severity.Low, "Чистка следов", "Удалены файлы Prefetch: " + pf.Count,
                    "Windows сама удаляет старые записи, иногда сотнями за раз. Подозрительно, если это случилось прямо перед проверкой. По имени видно, что запускали.", null, pf.Max(x => x.Time));
                f.Items = pf.OrderByDescending(x => x.Time).Select(x => x.Time.ToString("dd.MM HH:mm:ss") + "  " + x.Name).Distinct().Take(60).ToList();
            }

            List<string> plain = new List<string>();
            foreach (Rec r in deleted.Where(x => !x.Name.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)).OrderByDescending(x => x.Time))
            {
                string d = dir(r.Parent), full = d + "\\" + r.Name;
                string w = c.Words.MatchStrong(r.Name);
                if (w != null) c.Add(Severity.High, "Удалённые файлы", "Удалён файл с названием из списка: " + r.Name, "Совпало слово: " + w, full, r.Time);
                else if (r.Name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) && d.EndsWith("\\mods", StringComparison.OrdinalIgnoreCase))
                    c.Add(Severity.Medium, "Удалённые файлы", "Из папки mods удалён мод: " + r.Name, "Спросите, что это за мод и зачем его удалили.", full, r.Time);
                else if (!Paths.InWindows(d + "\\") && d.IndexOf("\\Program Files", StringComparison.OrdinalIgnoreCase) < 0)
                    plain.Add(r.Time.ToString("dd.MM HH:mm:ss") + "  " + full);
            }
            plain = plain.Distinct().ToList();
            if (plain.Count > 0)
            {
                Finding f = c.Add(Severity.Low, "Удалённые файлы", "Удалённые exe, dll и jar на диске " + drive + ": " + plain.Count,
                    "Здесь много обычных обновлений. Ищите незнакомые имена незадолго до проверки." + (plain.Count > 80 ? " Показаны последние 80." : ""), null, null);
                f.Items = plain.Take(80).ToList();
            }

            List<string> ren = renamed.Where(x => !Paths.InWindows(dir(x.Parent) + "\\"))
                .Where(x => System.IO.Path.GetExtension(Clean(x.Name)).ToLowerInvariant() != System.IO.Path.GetExtension(Clean(x.NewName)).ToLowerInvariant())
                .OrderByDescending(x => x.Time).Select(x => x.Time.ToString("dd.MM HH:mm:ss") + "  " + dir(x.Parent) + "\\" + x.Name + " → " + x.NewName).Distinct().ToList();
            if (ren.Count > 0)
            {
                Finding f = c.Add(Severity.Low, "Удалённые файлы", "Программам меняли расширение: " + ren.Count, "Так прячут exe и dll под картинку или текст. Обновления тоже так делают (.old, .tmp).", null, null);
                f.Items = ren.Take(60).ToList();
            }
        }

        static string Clean(string n) { return new string(n.Where(x => System.IO.Path.GetInvalidFileNameChars().All(y => y != x)).ToArray()); }

        static string DirPath(SafeFileHandle vol, ulong id)
        {
            Native.FILE_ID_DESCRIPTOR d = new Native.FILE_ID_DESCRIPTOR { dwSize = 24, Type = 0, FileId = (long)id };
            using (SafeFileHandle h = Native.OpenFileById(vol, ref d, 0, 7, IntPtr.Zero, 0x02000000))
            {
                if (h.IsInvalid) return "(папка удалена)";
                StringBuilder sb = new StringBuilder(2048);
                uint n = Native.GetFinalPathNameByHandle(h, sb, (uint)sb.Capacity, 0);
                string s = sb.ToString();
                return n == 0 ? "?" : s.StartsWith("\\\\?\\") ? s.Substring(4) : s;
            }
        }
    }

    class RecycleBinCheck : ICheck
    {
        public string Name { get { return "Корзина"; } }

        public void Run(ScanContext c)
        {
            string sid = WindowsIdentity.GetCurrent().User.Value;
            List<string> items = new List<string>();
            foreach (DriveInfo d in DriveInfo.GetDrives().Where(x => x.IsReady && x.DriveType == DriveType.Fixed))
            {
                string dir = System.IO.Path.Combine(d.Name, "$Recycle.Bin", sid);
                if (!Directory.Exists(dir)) continue;
                foreach (string f in Directory.GetFiles(dir, "$I*"))
                {
                    byte[] b = File.ReadAllBytes(f);
                    if (b.Length < 30 || BitConverter.ToInt64(b, 0) != 2) continue;
                    DateTime t = DateTime.FromFileTime(BitConverter.ToInt64(b, 16));
                    int n = BitConverter.ToInt32(b, 24) * 2;
                    if (n <= 0 || 28 + n > b.Length || t < c.Now.AddDays(-7)) continue;
                    string p = Encoding.Unicode.GetString(b, 28, n).TrimEnd('\0');
                    string w = c.Words.MatchStrong(Paths.SafeName(p));
                    if (w != null) c.Add(Severity.High, "Удалённые файлы", "В корзине файл с названием из списка", "Совпало слово: " + w, p, t);
                    else if (new[] { ".exe", ".jar", ".dll" }.Any(x => p.EndsWith(x, StringComparison.OrdinalIgnoreCase))) items.Add(t.ToString("dd.MM HH:mm") + "  " + p);
                }
            }
            if (items.Count == 0) return;
            Finding i = c.Add(Severity.Low, "Удалённые файлы", "Программы и моды в корзине за 7 дней: " + items.Count, "Показаны только exe, dll и jar.", null, null);
            i.Items = items.OrderByDescending(x => x).Take(60).ToList();
        }
    }

    class CleanupCheck : ICheck
    {
        public string Name { get { return "Признаки чистки следов"; } }

        public void Run(ScanContext c)
        {
            foreach (string[] s in new[] {
                new[] { "SysMain", "создаёт Prefetch" }, new[] { "EventLog", "пишет журналы Windows" }, new[] { "PcaSvc", "следит за запуском программ" }, new[] { "DPS", "диагностика Windows" } })
            {
                try
                {
                    using (ServiceController sc = new ServiceController(s[0]))
                        if (sc.Status != ServiceControllerStatus.Running)
                            c.Add(s[0] == "EventLog" ? Severity.High : Severity.Low, "Чистка следов", "Служба " + s[0] + " не работает", "Она " + s[1] + ". Её отключают и «оптимизаторы» Windows, и те, кто прячет следы.", null, null);
                }
                catch (InvalidOperationException) { }
            }

            LogCleared(c, "System", 104);
            if (c.IsAdmin) LogCleared(c, "Security", 1102);

            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"))
            {
                object v = k != null ? k.GetValue("EnablePrefetcher") : null;
                if (v is int && (int)v == 0) c.Add(Severity.Medium, "Чистка следов", "Prefetch отключён в реестре", "Windows не записывает, какие программы запускали.", null, null);
            }

            if (!c.IsAdmin) return;
            List<string> ex = new List<string>();
            foreach (string sub in new[] { "Paths", "Processes", "Extensions" })
            {
                try
                {
                    using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\" + sub))
                        if (k != null) ex.AddRange(k.GetValueNames());
                }
                catch (System.Security.SecurityException) { c.Notes.Add("Исключения Defender прочитать не удалось."); break; }
                catch (UnauthorizedAccessException) { c.Notes.Add("Исключения Defender прочитать не удалось."); break; }
            }
            if (ex.Count > 0)
            {
                Finding f = c.Add(Severity.Low, "Чистка следов", "Исключения Windows Defender: " + ex.Count, "Читы часто просят добавить себя сюда. Загляните в эти папки.", null, null);
                f.Items = ex;
            }
        }

        static void LogCleared(ScanContext c, string log, int id)
        {
            try
            {
                EventLogQuery q = new EventLogQuery(log, PathType.LogName, "*[System[(EventID=" + id + ") and TimeCreated[timediff(@SystemTime) <= 1209600000]]]") { ReverseDirection = true };
                using (EventLogReader r = new EventLogReader(q))
                using (EventRecord e = r.ReadEvent())
                    if (e != null)
                        c.Add(e.TimeCreated > c.Now.AddDays(-1) ? Severity.High : Severity.Medium, "Чистка следов", "Журнал Windows очищали (" + log + ")", "Обычный игрок этого не делает. Спросите, зачем.", null, e.TimeCreated);
            }
            catch (EventLogException e) { c.Notes.Add("Журнал " + log + " не прочитан: " + e.Message); }
        }
    }

    class NetworkCheck : ICheck
    {
        public string Name { get { return "Подключения и второй ПК"; } }

        static readonly Dictionary<string, string> Remote = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "sunshine.exe", "Sunshine" }, { "moonlight.exe", "Moonlight" }, { "parsecd.exe", "Parsec" }, { "rustdesk.exe", "RustDesk" }, { "anydesk.exe", "AnyDesk" },
            { "teamviewer.exe", "TeamViewer" }, { "input-leap.exe", "Input Leap" }, { "barrier.exe", "Barrier" }, { "synergy.exe", "Synergy" }, { "deskflow.exe", "Deskflow" }
        };

        public void Run(ScanContext c)
        {
            List<string> outside = new List<string>();
            foreach (KeyValuePair<int, IPEndPoint> e in Connections(2).Concat(Connections(23)))
            {
                ProcInfo p = c.Java.FirstOrDefault(x => x.Pid == e.Key);
                if (p == null) continue;
                if (IsLocal(e.Value.Address))
                    c.Add(e.Value.Port == 25565 ? Severity.High : Severity.Medium, "Сеть", "Игра подключена к локальному адресу " + e.Value,
                        "Между игрой и сервером может стоять прокси на этом или втором ПК. Так же выглядит связь с лаунчером, VPN или своим сервером. Посмотрите адрес сервера в игре.", null, null);
                else outside.Add(e.Value.ToString());
            }
            if (outside.Count > 0)
            {
                Finding f = c.Add(Severity.Info, "Сеть", "Внешние подключения игры: " + outside.Count, "Среди них должен быть адрес вашего сервера. Если его нет, играют не отсюда или через прокси.", null, null);
                f.Items = outside.Distinct().ToList();
            }

            foreach (ProcInfo p in c.Processes)
            {
                string n;
                if (Remote.TryGetValue(p.Name, out n))
                    c.Add(Severity.Low, "Сеть", "Работает программа удалённого доступа: " + n, "Если это не ваша программа для проверки, спросите, кто и откуда подключён.", p.Path, p.Start);
            }
            DnsWords(c);
        }

        // Из кэша DNS берутся только совпадения со списком слов. Остальные сайты игрока не сохраняются.
        static void DnsWords(ScanContext c)
        {
            ProcessStartInfo i = new ProcessStartInfo(System.IO.Path.Combine(Environment.SystemDirectory, "ipconfig.exe"), "/displaydns")
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
            HashSet<string> hits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (Process p = Process.Start(i))
            {
                string line;
                while ((line = p.StandardOutput.ReadLine()) != null)
                    if (c.Words.MatchStrong(line) != null) hits.Add(line.Substring(line.LastIndexOf(": ") + 1).Trim());
            }
            if (hits.Count == 0) return;
            Finding f = c.Add(Severity.Medium, "Сеть", "Компьютер недавно обращался к сайтам из списка", "Посещение сайта ещё не доказывает использование чита.", null, null);
            f.Items = hits.Take(20).ToList();
        }

        public static List<IPEndPoint> Outside(int pid)
        {
            return Connections(2).Concat(Connections(23)).Where(e => e.Key == pid && !IsLocal(e.Value.Address)).Select(e => e.Value).ToList();
        }

        static bool IsLocal(IPAddress a)
        {
            if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
            if (IPAddress.IsLoopback(a) || a.IsIPv6LinkLocal) return true;
            byte[] b = a.GetAddressBytes();
            if (b.Length == 16) return (b[0] & 0xFE) == 0xFC;
            return b[0] == 10 || b[0] == 192 && b[1] == 168 || b[0] == 172 && b[1] >= 16 && b[1] < 32;
        }

        static List<KeyValuePair<int, IPEndPoint>> Connections(int af)
        {
            List<KeyValuePair<int, IPEndPoint>> res = new List<KeyValuePair<int, IPEndPoint>>();
            int size = 0;
            Native.GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, 5, 0);
            size += 16384;
            IntPtr t = Marshal.AllocHGlobal(size);
            try
            {
                if (Native.GetExtendedTcpTable(t, ref size, false, af, 5, 0) != 0) return res;
                int n = Marshal.ReadInt32(t), row = af == 2 ? 24 : 56;
                for (int i = 0; i < n; i++)
                {
                    byte[] b = new byte[row];
                    Marshal.Copy(new IntPtr(t.ToInt64() + 4 + i * row), b, 0, row);
                    int state = BitConverter.ToInt32(b, af == 2 ? 0 : 48);
                    if (state != 5) continue; // только установленные
                    byte[] addr = new byte[af == 2 ? 4 : 16];
                    Buffer.BlockCopy(b, af == 2 ? 12 : 24, addr, 0, addr.Length);
                    int po = af == 2 ? 16 : 44;
                    res.Add(new KeyValuePair<int, IPEndPoint>(BitConverter.ToInt32(b, af == 2 ? 20 : 52), new IPEndPoint(new IPAddress(addr), b[po] << 8 | b[po + 1])));
                }
            }
            finally { Marshal.FreeHGlobal(t); }
            return res;
        }
    }
}
