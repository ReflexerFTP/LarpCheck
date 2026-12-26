using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace LarpCheck
{
    // Код вида 4821-2: часть после дефиса задаёт часы наблюдения, поэтому срок виден игроку до согласия.
    static class WatchCode
    {
        public static int Hours(string code)
        {
            Match m = Regex.Match(code ?? "", "^[A-Z0-9]{3,12}-([1-3])$", RegexOptions.IgnoreCase);
            return m.Success ? int.Parse(m.Groups[1].Value) : 0;
        }

        public static string Text(int hours) { return hours == 1 ? "1 час" : hours + " часа"; }
    }

    // Свой сервер кодов (папка relay). Нужен, если вебхук не должен лежать в программе.
    class Relay : Channel
    {
        readonly string url;
        string session = "";

        public Relay(string address) { url = address.TrimEnd('/'); }

        public override void Start(ScanContext c, int hours)
        {
            StringBuilder sum = new StringBuilder();
            sum.Append("Серьёзно: ").Append(c.Findings.Count(f => f.Severity == Severity.High)).Append(", проверить: ").Append(c.Findings.Count(f => f.Severity == Severity.Medium));
            sum.Append("\nСервер: ").Append(GameInfo.Server(c)).Append("\nНик в игре: ").Append(GameInfo.Nick(c));
            foreach (Finding f in c.Findings.Where(x => x.Severity == Severity.High).Take(10)) sum.Append("\n- ").Append(Hide(f.Title));
            string answer;
            try { answer = Post("/api/start", "nick", c.Nick, "code", c.Code.ToUpperInvariant(), "game", c.Java.Any(ProcessCheck.IsGame) ? "1" : "0", "text", sum.ToString()); }
            catch (WebException e)
            {
                HttpWebResponse r = e.Response as HttpWebResponse;
                throw new InvalidOperationException(r != null && r.StatusCode == HttpStatusCode.Forbidden
                    ? "Код не подошёл: он для другого ника, уже использован или устарел. Попросите новый." : "Нет связи с сервером модераторов.");
            }
            if (!answer.StartsWith("ok ")) throw new InvalidOperationException("Сервер модераторов ответил непонятно.");
            session = answer.Substring(3).Trim();
        }

        public override void Found(List<Finding> found, string nick, string server)
        {
            foreach (Finding f in found)
            {
                string t = Describe(f, false) + "\nСервер: " + server;
                Event(f.Severity == Severity.High ? "found" : "doubt", t);
            }
        }

        public override void Event(string kind, string text) { Post("/api/event", "kind", kind, "text", text.Length > 1200 ? text.Substring(0, 1200) : text); }
        public override void Beat() { Post("/api/beat"); }

        string Post(string path, params string[] kv)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            StringBuilder b = new StringBuilder("session=" + session);
            for (int i = 0; i + 1 < kv.Length; i += 2) b.Append('&').Append(kv[i]).Append('=').Append(Uri.EscapeDataString(kv[i + 1] ?? ""));
            byte[] body = Encoding.ASCII.GetBytes(b.ToString());
            HttpWebRequest r = (HttpWebRequest)WebRequest.Create(url + path);
            r.Method = "POST";
            r.ContentType = "application/x-www-form-urlencoded";
            r.UserAgent = "LarpCheck";
            r.Timeout = r.ReadWriteTimeout = 10000;
            r.AllowAutoRedirect = false;
            r.ServicePoint.Expect100Continue = false;
            using (Stream s = r.GetRequestStream()) s.Write(body, 0, body.Length);
            using (WebResponse a = r.GetResponse())
            using (StreamReader s = new StreamReader(a.GetResponseStream(), Encoding.UTF8)) return s.ReadToEnd();
        }
    }

    // Следит за Minecraft до конца срока. Запускается только после отдельного согласия и виден в трее.
    class Watcher
    {
        public static int TickMs = 10000, BeatMs = 60000, TestSeconds = 0;

        class Known { public string Name; public int Looks; }
        class Message { public string Kind, Text, Nick, Server; public List<Finding> Found; }

        readonly Channel channel;
        readonly ScanContext first;
        readonly int hours;
        readonly Stopwatch clock = new Stopwatch(); // часы Windows можно перевести, секундомер нельзя
        readonly ManualResetEvent stop = new ManualResetEvent(false);
        readonly HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<int, Known> known = new Dictionary<int, Known>();
        readonly Dictionary<int, ProcInfo> games = new Dictionary<int, ProcInfo>();
        readonly Queue<Message> queue = new Queue<Message>();
        readonly List<double> deepAt = new List<double>();
        Timer beat;
        string reason;
        bool broken;

        public event Action Finished = delegate { };
        public bool Running { get; private set; }

        public Watcher(ScanContext scan, int hours, Channel channel)
        {
            first = scan;
            this.hours = hours;
            this.channel = channel;
        }

        double Total { get { return TestSeconds > 0 ? TestSeconds : hours * 3600; } }
        public TimeSpan Left { get { return TimeSpan.FromSeconds(Math.Max(0, Total - clock.Elapsed.TotalSeconds)); } }

        // Бросает исключение с понятным текстом, если связаться с модераторами не удалось.
        public void Start()
        {
            channel.Start(first, hours);

            foreach (Finding f in first.Findings) seen.Add(Key(f));
            foreach (ProcInfo p in first.Java.Where(ProcessCheck.IsGame)) games[p.Pid] = p;
            foreach (Process p in Process.GetProcesses())
                using (p) known[p.Id] = new Known { Name = p.ProcessName, Looks = games.ContainsKey(p.Id) || !IsJavaName(p.ProcessName) ? 99 : 0 };
            Random r2 = new Random();
            deepAt.Add(Total * (0.10 + 0.35 * r2.NextDouble()));
            deepAt.Add(Total * (0.55 + 0.35 * r2.NextDouble()));

            clock.Start();
            Running = true;
            beat = new Timer(delegate { Beat(); }, null, BeatMs, BeatMs);
            Thread t = new Thread(Loop) { IsBackground = true, Priority = ThreadPriority.BelowNormal, Name = "watch" };
            t.Start();
        }

        public void Stop(string why)
        {
            reason = why;
            stop.Set();
        }

        static bool IsJavaName(string n) { return n.Equals("javaw", StringComparison.OrdinalIgnoreCase) || n.Equals("java", StringComparison.OrdinalIgnoreCase); }
        // Адрес в памяти каждый раз разный, поэтому в ключ не входит.
        static string Key(Finding f) { return f.Title + "|" + (f.Path != null && f.Path.StartsWith("адрес ") ? "" : f.Path); }

        void Beat()
        {
            try { channel.Beat(); }
            catch (WebException) { }
        }

        void Loop()
        {
            for (int tick = 0; !stop.WaitOne(tick == 0 ? 0 : TickMs) && Left > TimeSpan.Zero; tick++)
            {
                try { Tick(tick); }
                catch (Exception e)
                {
                    if (!broken) Send("error", e.GetType().Name + ": " + e.Message);
                    broken = true;
                }
                Flush();
#if TESTMODE
                Console.WriteLine("tick " + tick + " at " + clock.ElapsedMilliseconds + " ms, games " + games.Count);
#endif
            }
            beat.Dispose();
            Send(reason != null ? "stop" : "finish", reason ?? "");
            for (int i = 0; i < 4 && !Flush(); i++) Thread.Sleep(2000);
            Running = false;
            Finished();
        }

        void Tick(int tick)
        {
            Processes();
            ScanContext c = new ScanContext { Words = first.Words, IsAdmin = first.IsAdmin, Nick = first.Nick };
            c.Java = games.Values.ToList();
            c.GameStart = c.Java.Where(p => p.Start.HasValue).Select(p => p.Start).Min();
            if (c.Java.Count > 0)
            {
                Try(c, new ModulesCheck());
                Try(c, new ThreadCheck());
                Try(c, new HandleCheck());
                if (tick % 3 == 0) Try(c, new HookCheck());
                bool deep = deepAt.Count > 0 && clock.Elapsed.TotalSeconds >= deepAt[0];
                if (deep) deepAt.RemoveAt(0);
                Try(c, new MemoryCheck { Deep = deep, Threads = 1 });
            }
            Try(c, new WindowCheck());
            Report(c);
        }

        void Try(ScanContext c, ICheck check)
        {
            try { check.Run(c); }
            catch (System.ComponentModel.Win32Exception) { }
            catch (InvalidOperationException) { } // игра закрылась во время проверки
        }

        void Processes()
        {
            Dictionary<int, string> now = new Dictionary<int, string>();
            foreach (Process p in Process.GetProcesses()) using (p) now[p.Id] = p.ProcessName;

            int before = games.Count;
            foreach (int pid in known.Keys.Where(x => !now.ContainsKey(x) || now[x] != known[x].Name).ToList()) { known.Remove(pid); games.Remove(pid); }
            if (before > 0 && games.Count == 0) Send("game_closed", "");

            foreach (KeyValuePair<int, string> p in now)
            {
                Known k;
                if (!known.TryGetValue(p.Key, out k)) known[p.Key] = k = new Known { Name = p.Value };
                // Java загружает библиотеки не сразу, поэтому новый процесс смотрим около двух минут.
                if (k.Looks >= 12) continue;
                string path = Native.ProcessPath(p.Key);
                if (k.Looks++ == 0 && path.Length > 0 && !Paths.InWindows(path)) NewProgram(path);
                if (Paths.InWindows(path) || !IsJavaName(p.Value) && !Native.Modules(p.Key).Any(m => m.EndsWith("\\jvm.dll", StringComparison.OrdinalIgnoreCase))) continue;
                ProcInfo info = ProcessCheck.Query(p.Key).FirstOrDefault();
                if (info == null || !ProcessCheck.IsGame(info)) continue;
                k.Looks = 99;
                games[p.Key] = info;
                Send("game_started", "");
                ScanContext c = new ScanContext { Words = first.Words };
                c.Java.Add(info);
                Try(c, new JavaArgsCheck());
                Try(c, new ModsCheck());
                Report(c);
            }
        }

        void NewProgram(string path)
        {
            ScanContext c = new ScanContext { Words = first.Words, GameStart = first.GameStart };
            ExecRecord r = new ExecRecord { Path = path, Last = DateTime.Now };
            r.Sources.Add("запущена во время наблюдения");
            ExecutionCheck.Judge(c, r);
            if (Paths.IsLoose(path))
            {
                Finding f = Content.Judge(path, first.Words);
                if (f != null) c.Findings.Add(f);
            }
            Report(c);
        }

        // Всё, что нашлось за один проход, уходит одним сообщением.
        void Report(ScanContext c)
        {
            List<Finding> fresh = Channel.Worth(c.Findings).Where(f => seen.Add(Key(f))).ToList();
            if (fresh.Count == 0) return;
            ScanContext g = new ScanContext { Java = games.Values.ToList() };
            lock (queue) if (queue.Count < 100) queue.Enqueue(new Message { Found = fresh, Nick = GameInfo.Nick(g), Server = GameInfo.Server(g) });
        }

        void Send(string kind, string text)
        {
            lock (queue) if (queue.Count < 100) queue.Enqueue(new Message { Kind = kind, Text = text });
        }

        // Без связи сообщения ждут в очереди.
        bool Flush()
        {
            while (true)
            {
                Message m;
                lock (queue) { if (queue.Count == 0) return true; m = queue.Peek(); }
                try { if (m.Found != null) channel.Found(m.Found, m.Nick, m.Server); else channel.Event(m.Kind, m.Text); }
                catch (WebException e)
                {
                    // Нет связи или сбой на той стороне: попробуем позже. Отказ повторять бессмысленно.
                    HttpWebResponse r = e.Response as HttpWebResponse;
                    if (r == null || (int)r.StatusCode >= 500) return false;
                }
                lock (queue) queue.Dequeue();
            }
        }
    }
}
