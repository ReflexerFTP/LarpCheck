using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace LarpCheck
{
    // Куда уходят находки: прямо в Discord (src/webhook.txt) или на свой сервер (src/server.txt).
    abstract class Channel
    {
        // Бросает InvalidOperationException с понятным текстом, если начать не удалось.
        public abstract void Start(ScanContext c, int hours);
        public abstract void Found(List<Finding> found, string nick, string server);
        public abstract void Event(string kind, string text);
        public abstract void Beat();

        public static string Webhook()
        {
#if TESTMODE
            string test = Environment.GetEnvironmentVariable("LARPCHECK_WEBHOOK");
            if (test != null) return test;
#endif
            return FirstUrl("webhook.txt");
        }

        public static string Server()
        {
#if TESTMODE
            string test = Environment.GetEnvironmentVariable("LARPCHECK_SERVER");
            if (test != null) return test;
#endif
            return FirstUrl("server.txt");
        }

        public static bool Ready { get { return Webhook().Length > 0 || Server().Length > 0; } }
        public static Channel Open() { return Webhook().Length > 0 ? (Channel)new Discord(Webhook()) : new Relay(Server()); }

        static string FirstUrl(string resource)
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(resource))
            using (StreamReader r = new StreamReader(s, Encoding.UTF8))
                return r.ReadToEnd().Split('\n').Select(x => x.Trim()).FirstOrDefault(x => x.StartsWith("http://") || x.StartsWith("https://")) ?? "";
        }

        // Модераторам уходит то, что стоит посмотреть. Слабые признаки остаются в программе.
        public static List<Finding> Worth(IEnumerable<Finding> all)
        {
            return all.Where(f => f.Severity >= Severity.Medium).OrderByDescending(f => (int)f.Severity).ToList();
        }

        // Имя пользователя Windows часто совпадает с настоящим именем, модераторам оно не нужно.
        public static string Hide(string s)
        {
            return Regex.Replace(s ?? "", "[A-Z]:\\\\Users\\\\[^\\\\/:*?\"<>|\\r\\n]+", "%USERPROFILE%", RegexOptions.IgnoreCase);
        }

        // Что нашли и почему это подозрительно.
        public static string Describe(Finding f, bool markdown)
        {
            Func<string, string> t = x => markdown ? Discord.Escape(Hide(x)) : Hide(x);
            StringBuilder b = new StringBuilder();
            b.Append(markdown ? "**" + t(f.Title) + "**" : t(f.Title));
            if (!string.IsNullOrEmpty(f.Detail)) b.Append("\nПочему: ").Append(t(f.Detail));
            if (!string.IsNullOrEmpty(f.Path)) b.Append("\nГде: ").Append(markdown ? "`" + Hide(f.Path).Replace('`', '\'') + "`" : Hide(f.Path));
            if (f.Time.HasValue) b.Append("\nВремя: ").Append(f.Time.Value.ToString("dd.MM.yyyy HH:mm"));
            foreach (string i in f.Items.Take(5)) b.Append("\n- ").Append(t(i.Length > 120 ? i.Substring(0, 120) + "…" : i));
            if (f.Items.Count > 5) b.Append("\n- и ещё ").Append(f.Items.Count - 5);
            return b.ToString();
        }
    }

    class Discord : Channel
    {
        const int Red = 0xE5534B, Yellow = 0xF0B849, Blue = 0x5B9BD5, Green = 0x57A773;
        const int Room = 3600; // у Discord предел 4096 на текст и 6000 на всё сообщение

        readonly string url;
        readonly object gate = new object();
        bool reported, stopSaid; // чтобы повтор после обрыва связи не прислал то же самое дважды
        // Сообщение о наблюдении одно, оно обновляется на месте и не засоряет канал.
        string message, who = "", code = "", server = "", state = "", game = "", problem = "";
        int count, color = Blue;
        long end;
        TimeSpan skew; // часы на ПК игрока могут быть переведены, берём время Discord

        public Discord(string webhook) { url = webhook.TrimEnd('/'); }

        // Итог проверки. Если ничего не нашли, в канал ничего не пишем. true: сообщение ушло.
        public bool Report(ScanContext c)
        {
            List<Finding> found = Worth(c.Findings);
            if (reported || found.Count == 0) return reported;
            code = c.Code;
            Post(found, Nick(c), GameInfo.Server(c), "при проверке");
            return reported = true;
        }

        public override void Start(ScanContext c, int hours)
        {
            try
            {
                Report(c);
                lock (gate)
                {
                    who = Nick(c);
                    code = c.Code;
                    server = GameInfo.Server(c);
                    count = Worth(c.Findings).Count;
                    game = c.Java.Any(ProcessCheck.IsGame) ? "запущен" : "не запущен. Если игрок сейчас на сервере, он играет с другого ПК";
                    if (message == null) message = (string)Send("POST", "?wait=true", Status())["id"]; // из ответа узнаём и точное время
                    end = Now() + hours * 3600;
                    state = "идёт до <t:" + end + ":t>";
                    Send("PATCH", "/messages/" + message, Status());
                }
            }
            catch (WebException e) { throw new InvalidOperationException(Why(e)); }
        }

        public override void Found(List<Finding> found, string nick, string where)
        {
            Post(found, nick.Length > 0 ? nick : who, where, "во время наблюдения");
            lock (gate) { count += found.Count; server = where; }
            try { Beat(); }
            catch (WebException) { } // счётчик обновится со следующим сигналом
        }

        public override void Event(string kind, string text)
        {
            lock (gate)
            {
                string now = "<t:" + Now() + ":t>";
                if (kind == "game_closed") game = "закрыт в " + now + ". Если игрок сейчас на сервере, он играет с другого ПК";
                else if (kind == "game_started") game = "запущен в " + now;
                else if (kind == "error") problem = "\nЧасть проверок не работает: " + Escape(Hide(text));
                else if (kind == "finish") { state = "закончено в " + now + ", время вышло"; color = Green; }
                else if (kind == "stop")
                {
                    if (!stopSaid) Send("POST", "", Embed("Игрок остановил наблюдение: " + who, Escape(text), Yellow, Fields()));
                    stopSaid = true;
                    state = "остановлено игроком в " + now;
                    color = Yellow;
                }
            }
            Beat();
        }

        public override void Beat()
        {
            lock (gate) if (message != null) Send("PATCH", "/messages/" + message, Status());
        }

        public static string Why(WebException e)
        {
            HttpWebResponse r = e.Response as HttpWebResponse;
            if (r == null) return "Нет связи с Discord.";
            return r.StatusCode == HttpStatusCode.NotFound || r.StatusCode == HttpStatusCode.Unauthorized ? "Вебхук удалён, сообщите модератору." : "Discord ответил ошибкой " + (int)r.StatusCode + ".";
        }

        // Введённый ник и ник из игры: если они разные, игрок назвался чужим именем.
        static string Nick(ScanContext c)
        {
            string real = GameInfo.Nick(c);
            if (real.Length == 0) return c.Nick + " (ник в игре не виден)";
            return string.Equals(real, c.Nick, StringComparison.OrdinalIgnoreCase) ? c.Nick : c.Nick + " (в игре " + real + ")";
        }

        long Now() { return (long)(DateTime.UtcNow + skew - new DateTime(1970, 1, 1)).TotalSeconds; }

        void Post(List<Finding> found, string nick, string where, string when)
        {
            StringBuilder b = new StringBuilder();
            int n = 0;
            foreach (Finding f in found)
            {
                string t = (f.Severity == Severity.High ? "🔴 " : "🟡 ") + Describe(f, true);
                if (t.Length > 1200) t = t.Substring(0, 1200) + "…";
                if (b.Length + t.Length > Room) break;
                b.Append(n++ > 0 ? "\n\n" : "").Append(t);
            }
            if (n < found.Count) b.Append("\n\nИ ещё ").Append(found.Count - n).Append(", они видны в программе у игрока.");
            bool high = found.Any(f => f.Severity == Severity.High);
            List<object> fields = new List<object> { Field("Ник", nick), Field("Сервер", where), Field("Код", code.Length > 0 ? code : "не введён") };
            Send("POST", "", Embed((high ? "Найдены признаки чита " : "Стоит проверить: признаки ") + when, b.ToString(), high ? Red : Yellow, fields));
        }

        List<object> Fields() { return new List<object> { Field("Ник", who), Field("Сервер", server), Field("Код", code) }; }

        object Status()
        {
            List<object> f = Fields();
            f.Add(Raw("Minecraft", game, false));
            f.Add(Raw("Последний сигнал", "<t:" + Now() + ":R>", true));
            f.Add(Raw("Находок", count.ToString(), true));
            return Embed("Наблюдение: " + who, "Состояние: " + (state.Length > 0 ? state : "начинается")
                + (color == Blue ? ".\nСигнал обновляется раз в минуту. Если он старше 5 минут, программу закрыли силой, выключили ПК или пропал интернет." : ".") + problem, color, f);
        }

        static object Field(string name, string value) { return Raw(name, Escape(value), true); }

        static object Raw(string name, string value, bool inline)
        {
            return new Dictionary<string, object> { { "name", name }, { "value", value.Length == 0 ? "нет" : value.Length > 1000 ? value.Substring(0, 1000) : value }, { "inline", inline } };
        }

        static object Embed(string title, string text, int color, List<object> fields)
        {
            Dictionary<string, object> e = new Dictionary<string, object>
            {
                { "title", title.Length > 250 ? title.Substring(0, 250) : title }, { "description", text }, { "color", color }, { "fields", fields },
                { "footer", new Dictionary<string, object> { { "text", "LarpCheck. Это повод проверить игрока, а не доказательство." } } }
            };
            // Без упоминаний: ник или имя файла не должны позвать весь канал.
            return new Dictionary<string, object> { { "embeds", new[] { e } }, { "allowed_mentions", new Dictionary<string, object> { { "parse", new string[0] } } } };
        }

        // Ник и имена файлов приходят с ПК игрока, поэтому разметку и ссылки обезвреживаем.
        public static string Escape(string s)
        {
            s = Regex.Replace(s ?? "", "[\\x00-\\x09\\x0B-\\x1F]", "");
            return Regex.Replace(s, "([\\\\*_~`|>\\[\\]()#@<])", "\\$1").Replace("://", ": //");
        }

        Dictionary<string, object> Send(string method, string path, object body)
        {
            byte[] data = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(body));
            for (int i = 0; ; i++)
            {
                try { return Once(method, path, data); }
                catch (WebException e)
                {
                    HttpWebResponse r = e.Response as HttpWebResponse;
                    if (r == null || (int)r.StatusCode != 429 || i >= 4) throw;
                    double wait; // Discord просит подождать
                    double.TryParse(r.Headers["Retry-After"], NumberStyles.Float, CultureInfo.InvariantCulture, out wait);
                    r.Close();
                    Thread.Sleep((int)(Math.Min(30, Math.Max(0.5, wait)) * 1000));
                }
            }
        }

        Dictionary<string, object> Once(string method, string path, byte[] data)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            HttpWebRequest r = (HttpWebRequest)WebRequest.Create(url + path);
            r.Method = method;
            r.ContentType = "application/json";
            r.UserAgent = "LarpCheck";
            r.Timeout = r.ReadWriteTimeout = 10000;
            r.AllowAutoRedirect = false;
            r.ServicePoint.Expect100Continue = false;
            using (Stream s = r.GetRequestStream()) s.Write(data, 0, data.Length);
            using (WebResponse a = r.GetResponse())
            using (StreamReader s = new StreamReader(a.GetResponseStream(), Encoding.UTF8))
            {
                DateTimeOffset real;
                if (DateTimeOffset.TryParse(a.Headers["Date"], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out real)) skew = real.UtcDateTime - DateTime.UtcNow;
                string text = s.ReadToEnd();
                return text.StartsWith("{") ? new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(text) : null;
            }
        }
    }

    // Ник и сервер берём из самой игры: введённому руками верить нельзя.
    static class GameInfo
    {
        // Начало строки обязательно: иначе адрес можно было бы подделать сообщением в чате.
        static readonly Regex Connect = new Regex("^(?:\\[[^\\]]*\\]\\s?){2,3}:\\s*Connecting to ([\\w.\\-:\\[\\]]{1,120}?),\\s*(\\d{1,5})\\s*$");

        public static string Nick(ScanContext c)
        {
            return string.Join(", ", c.Java.Select(p => ProcessCheck.Arg(p, "username")).Where(x => x.Length > 0).Distinct().Take(3));
        }

        public static string Server(ScanContext c)
        {
            List<string> res = new List<string>();
            foreach (ProcInfo p in c.Java.Where(ProcessCheck.IsGame))
            {
                string host = FromLog(p);
                // 443 и 80 это сайты: Mojang, скины, обновления модов.
                string ip = string.Join(", ", NetworkCheck.Outside(p.Pid).Where(e => e.Port != 443 && e.Port != 80).Select(e => e.ToString()).Distinct().Take(3));
                if (host.Length > 0) res.Add(host + (ip.Length > 0 ? ", IP " + ip : ", сейчас не подключён"));
                else if (ip.Length > 0) res.Add("IP " + ip);
            }
            return res.Count > 0 ? string.Join("; ", res) : c.Java.Any(ProcessCheck.IsGame) ? "не на сервере" : "Minecraft закрыт";
        }

        // Последняя строка «Connecting to адрес, порт». Остальное из лога не сохраняется.
        static string FromLog(ProcInfo p)
        {
            string dir = ProcessCheck.Arg(p, "gameDir"), last = "";
            try
            {
                if (dir.Length == 0 || !Path.IsPathRooted(dir)) dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), ".minecraft");
                string log = Path.Combine(dir, "logs", "latest.log");
                // Лог от прошлого запуска не подходит.
                if (!File.Exists(log) || p.Start.HasValue && File.GetLastWriteTime(log) < p.Start.Value) return "";
                using (StreamReader r = new StreamReader(new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete), Encoding.UTF8))
                {
                    string line;
                    while ((line = r.ReadLine()) != null)
                    {
                        if (line.Length > 300 || line.IndexOf("Connecting to", StringComparison.Ordinal) < 0) continue;
                        Match m = Connect.Match(line);
                        if (m.Success) last = m.Groups[1].Value + ":" + m.Groups[2].Value;
                    }
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (ArgumentException) { }
            return last;
        }
    }
}
