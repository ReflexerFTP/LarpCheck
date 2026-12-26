using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Principal;
using System.Text;

namespace LarpCheck
{
    public enum Severity { Info = 0, Low = 1, Medium = 2, High = 3 }

    public class Finding
    {
        public Severity Severity;
        public string Category;
        public string Title;
        public string Detail;
        public string Path;
        public DateTime? Time;
        public List<string> Items = new List<string>();
    }

    public class ProcInfo
    {
        public int Pid;
        public int ParentPid;
        public string Name = "";
        public string Path = "";
        // Содержит токен сессии Minecraft. Никогда не выводить целиком в отчёт.
        public string CommandLine = "";
        public DateTime? Start;
    }

    public class ScanContext
    {
        public string Nick = "";
        public string Code = "";
        public bool IsAdmin;
        public DateTime Now = DateTime.Now;
        public DateTime? GameStart;
        public List<ProcInfo> Processes = new List<ProcInfo>();
        public List<ProcInfo> Java = new List<ProcInfo>();
        public List<Finding> Findings = new List<Finding>();
        public List<string> Notes = new List<string>();
        // Недавно запущенные программы вне обычных папок, их содержимое проверяется отдельно.
        public List<string> Recent = new List<string>();
        public List<string> Done = new List<string>();
        public WordList Words;
        public Action<string> Progress = delegate { };

        // Начало интересующего нас отрезка: за 2 часа до запуска игры, иначе последние сутки.
        public DateTime WindowStart
        {
            get { return GameStart.HasValue ? GameStart.Value.AddHours(-2) : Now.AddHours(-24); }
        }

        public Finding Add(Severity s, string category, string title, string detail, string path, DateTime? time)
        {
            Finding f = new Finding { Severity = s, Category = category, Title = title, Detail = detail, Path = path, Time = time };
            Findings.Add(f);
            return f;
        }
    }

    // Список слов: "strong" достаточно характерны сами по себе, "weak" могут совпасть случайно.
    public class WordList
    {
        public readonly List<string> Strong = new List<string>();
        public readonly List<string> Weak = new List<string>();
        public readonly List<string> Classes = new List<string>();
        public readonly List<string> Folders = new List<string>();
        public readonly List<string> Files = new List<string>();

        public static WordList Load()
        {
            WordList w = new WordList();
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("words.txt"))
            using (StreamReader r = new StreamReader(s, Encoding.UTF8))
                w.Parse(r.ReadToEnd());
            return w;
        }

        void Parse(string text)
        {
            foreach (string raw in text.Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                int i = line.IndexOf(':');
                if (i < 0) continue;
                string kind = line.Substring(0, i).Trim().ToLowerInvariant();
                string value = line.Substring(i + 1).Trim(), word = value.ToLowerInvariant();
                if (word.Length < 4) continue;
                if (kind == "strong") Strong.Add(word);
                else if (kind == "weak") Weak.Add(word);
                else if (kind == "class") Classes.Add(word);
                else if (kind == "folder") Folders.Add(value);
                else if (kind == "file") Files.Add(value);
            }
        }

        public string MatchStrong(string text) { return Match(Strong, text); }
        public string MatchWeak(string text) { return Match(Weak, text); }

        static string Match(List<string> words, string text)
        {
            if (string.IsNullOrEmpty(text)) return null;
            string t = text.ToLowerInvariant();
            return words.FirstOrDefault(x => t.Contains(x));
        }
    }

    public interface ICheck
    {
        string Name { get; }
        void Run(ScanContext c);
    }

    public static class Scanner
    {
        public static ScanContext Run(string nick, string code, Action<int, int, string> progress)
        {
            ScanContext c = new ScanContext();
            c.Nick = nick;
            c.Code = code;
            c.Words = WordList.Load();
            c.IsAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
            if (!c.IsAdmin)
                c.Notes.Add("Нет прав администратора: часть следов (Prefetch, BAM, журнал USN) прочитать нельзя.");

            ICheck[] checks =
            {
                new ProcessCheck(), new JavaArgsCheck(), new ModsCheck(), new ModulesCheck(), new ThreadCheck(),
                new HookCheck(), new WindowCheck(), new MemoryCheck(), new HandleCheck(), new ExecutionCheck(),
                new ContentCheck(), new TraceCheck(), new UsnCheck(), new RecycleBinCheck(),
                new CleanupCheck(), new NetworkCheck()
            };
            int step = 0;
            c.Progress = delegate (string m) { progress(step, checks.Length, m); };
            for (; step < checks.Length; step++)
            {
                ICheck check = checks[step];
                c.Progress(check.Name);
                try
                {
                    check.Run(c);
                    // Подписи запущенных программ считаются долго, поэтому начинаем заранее, пока читается память игры.
                    if (step == 0) System.Threading.Tasks.Task.Factory.StartNew(delegate { Sig.Warm(c.Processes.Select(p => p.Path).Where(p => p.Length > 0).ToList()); });
                    c.Done.Add(check.Name);
                }
                catch (Exception e)
                {
                    c.Notes.Add("Проверка «" + check.Name + "» не выполнена: " + e.Message);
                }
            }
            Report.AddSummary(c);
            c.Findings = c.Findings.OrderByDescending(f => (int)f.Severity).ThenBy(f => f.Category).ToList();
            return c;
        }
    }

    public static class Paths
    {
        static readonly string Win = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant() + "\\";

        public static bool InWindows(string p) { return (p ?? "").ToLowerInvariant().StartsWith(Win); }

        // Места, куда программы попадают без установки.
        public static bool IsLoose(string p)
        {
            string s = (p ?? "").ToLowerInvariant();
            if (s.Contains("\\appdata\\") || s.Contains("\\temp\\") || s.Contains("\\downloads\\") || s.Contains("\\desktop\\")
                || s.Contains("\\documents\\") || s.StartsWith("c:\\programdata\\") || s.StartsWith("c:\\users\\public\\"))
                return true;
            try
            {
                if (s.Length > 2 && s[1] == ':')
                    return new DriveInfo(s.Substring(0, 1)).DriveType == DriveType.Removable;
            }
            catch (ArgumentException) { }
            return false;
        }

        public static string SafeName(string p)
        {
            if (string.IsNullOrEmpty(p)) return "";
            int i = p.LastIndexOf('\\');
            return i >= 0 ? p.Substring(i + 1) : p;
        }
    }
}
