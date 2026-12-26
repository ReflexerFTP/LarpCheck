// Проверяет LarpCheckTest.exe на поддельной игре. Настоящих читов здесь нет:
// процесс только изображает признаки внутри собственной памяти.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

static class Tests
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr LoadLibrary(string p);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)] static extern IntPtr GetProcAddress(IntPtr m, string n);
    [DllImport("kernel32.dll")] static extern IntPtr VirtualAlloc(IntPtr a, IntPtr size, uint type, uint prot);
    [DllImport("kernel32.dll")] static extern bool VirtualProtect(IntPtr a, IntPtr size, uint prot, out uint old);
    [DllImport("kernel32.dll")] static extern IntPtr CreateThread(IntPtr s, IntPtr stack, IntPtr start, IntPtr arg, uint flags, IntPtr id);
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("user32.dll")] static extern bool SetWindowDisplayAffinity(IntPtr w, uint a);

    const string Token = "SECRETTOKEN12345";
    const int FakeLife = 60000, ScanLimit = 45000;
    static readonly List<byte[]> Keep = new List<byte[]>();
    static readonly TcpClient link = new TcpClient(); // поле, иначе сборщик мусора закроет соединение
    static int failed;
    static string scanner, root, java, relay;

    static int Main(string[] a)
    {
        if (a.Length > 0 && a[0] == "reader") { OpenProcess(0x38, false, int.Parse(a[1])); Thread.Sleep(FakeLife); return 0; }
        if (Array.IndexOf(a, "--gameDir") >= 0) return Game(a);
        Console.OutputEncoding = new UTF8Encoding(false);
        scanner = Path.GetFullPath(a[0]);
        root = Path.GetFullPath(a[1]);
        java = a.Length > 2 ? a[2] : "";
        relay = a.Length > 3 ? a[3] : "";
        string only = a.Length > 4 ? a[4] : "";
        if (only == "clean") Scenario(false);
        else if (only == "dirty") Scenario(true);
        else if (only == "real") RealJava();
        else if (only == "watch") Watching();
        else if (only == "hook") Hook();
        else
        {
            // Каждый сценарий идёт в своём процессе, и его сканер видит только свою игру.
            // dirty и clean не пересекаются: поддельный steam.exe виден всему ПК.
            bool jdk = File.Exists(java);
            if (!jdk) Console.WriteLine("SKIPPED: нет JDK, настоящая Java и наблюдение не проверены");
            Together(jdk ? new[] { "dirty", "real" } : new[] { "dirty" });
            Together(jdk ? new[] { "clean", "hook", "watch" } : new[] { "clean", "hook" });
        }
        if (only.Length == 0) Console.WriteLine(failed == 0 ? "ALL OK" : "FAILED: " + failed);
        return failed;
    }

    static void Together(string[] names)
    {
        Process[] run = names.Select(n => Start(Process.GetCurrentProcess().MainModule.FileName, "\"" + scanner + "\" \"" + root + "\" \"" + java + "\" \"" + relay + "\" " + n, null)).ToArray();
        System.Threading.Tasks.Task<string>[] text = run.Select(p => p.StandardOutput.ReadToEndAsync()).ToArray();
        for (int i = 0; i < run.Length; i++)
        {
            Console.Write(text[i].Result);
            run[i].WaitForExit();
            failed += run[i].ExitCode;
        }
    }

    // ---- поддельная игра

    static string Arg(string[] a, string name)
    {
        int i = Array.IndexOf(a, name);
        return i >= 0 ? a[i + 1] : null;
    }

    static int Game(string[] a)
    {
        // Чат, ссылка и текстура не должны считаться читом.
        foreach (string s in new[] { "<player> he uses killaura and triggerbot", "https://site.example/wiki/a/killaura", "assets/textures/gui/killaura.png", "/report killaura" })
            Keep.Add(Encoding.ASCII.GetBytes("\0" + s + "\0"));
        LoadLibrary("ws2_32.dll");
        if (Arg(a, "--dll") != null)
        {
            Keep.Add(Encoding.ASCII.GetBytes("\0dev/example/modules/combat/KillAura\0"));
            foreach (string d in Arg(a, "--dll").Split('|')) if (LoadLibrary(d) == IntPtr.Zero) return 5;
            Pretend();
            link.Connect(IPAddress.Loopback, int.Parse(Arg(a, "--port")));
            byte[] big = new byte[256 << 20]; // чтобы видеть скорость поиска
            new Random(1).NextBytes(big);
            Keep.Add(big);
        }
        Console.WriteLine("ready");
        string flag = Arg(a, "--flag");
        for (int i = 0; i < FakeLife / 100; i++)
        {
            if (flag != null && File.Exists(flag)) { Pretend(); flag = null; }
            Thread.Sleep(100);
        }
        GC.KeepAlive(Keep);
        return 0;
    }

    static void Pretend()
    {
        Keep.Add(Encoding.ASCII.GetBytes("\0.?AVTriggerBot@features@@\0"));
        // Заголовок DLL в исполняемой памяти без файла.
        byte[] pe = File.ReadAllBytes(Process.GetCurrentProcess().MainModule.FileName);
        Marshal.Copy(pe, 0, VirtualAlloc(IntPtr.Zero, new IntPtr(65536), 0x3000, 0x40), 4096);
        // Поток из памяти без файла: бесконечно вызывает Sleep(1000).
        IntPtr code = VirtualAlloc(IntPtr.Zero, new IntPtr(4096), 0x3000, 0x40);
        List<byte> c = new List<byte> { 0x48, 0x83, 0xEC, 0x28, 0x48, 0xBB };
        c.AddRange(BitConverter.GetBytes(GetProcAddress(LoadLibrary("kernel32.dll"), "Sleep").ToInt64()));
        c.AddRange(new byte[] { 0xB9, 0xE8, 0x03, 0, 0, 0xFF, 0xD3, 0xEB, 0xF7 });
        Marshal.Copy(c.ToArray(), 0, code, c.Count);
        CreateThread(IntPtr.Zero, IntPtr.Zero, code, IntPtr.Zero, 0, IntPtr.Zero);
        // Перехват GetKeyState в самом себе: переход на команду ret.
        IntPtr ret = VirtualAlloc(IntPtr.Zero, new IntPtr(4096), 0x3000, 0x40), f = GetProcAddress(LoadLibrary("user32.dll"), "GetKeyState");
        Marshal.WriteByte(ret, 0xC3);
        List<byte> j = new List<byte> { 0x48, 0xB8 };
        j.AddRange(BitConverter.GetBytes(ret.ToInt64()));
        j.AddRange(new byte[] { 0xFF, 0xE0 });
        uint old;
        if (VirtualProtect(f, new IntPtr(16), 0x40, out old)) { Marshal.Copy(j.ToArray(), 0, f, j.Count); VirtualProtect(f, new IntPtr(16), old, out old); }
        // Окно, скрытое от записи экрана.
        Thread t = new Thread(delegate ()
        {
            using (System.Windows.Forms.Form w = new System.Windows.Forms.Form { Text = "LarpCheck test", ShowInTaskbar = false, Width = 160, Height = 60, StartPosition = System.Windows.Forms.FormStartPosition.Manual })
            {
                w.Shown += delegate { SetWindowDisplayAffinity(w.Handle, 0x11); };
                System.Windows.Forms.Application.Run(w);
            }
        });
        t.IsBackground = true;
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
    }

    // ---- помощники

    static void Jar(string path, params string[] entries)
    {
        using (ZipArchive z = ZipFile.Open(path, ZipArchiveMode.Create))
            foreach (string e in entries) using (Stream s = z.CreateEntry(e).Open()) s.WriteByte(1);
    }

    static Process Start(string exe, string args, string localAppData)
    {
        ProcessStartInfo i = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, StandardOutputEncoding = Encoding.UTF8 };
        i.EnvironmentVariables["LARPCHECK_PARENT"] = Process.GetCurrentProcess().Id.ToString();
        if (localAppData != null) i.EnvironmentVariables["LOCALAPPDATA"] = localAppData;
        return Process.Start(i);
    }

    static Process StartGame(string exe, string args)
    {
        Process g = Start(exe, args, null);
        if (g.StandardOutput.ReadLine() != "ready") throw new Exception("game did not start");
        return g;
    }

    static void Kill(IEnumerable<Process> run)
    {
        foreach (Process p in run) { try { if (!p.HasExited) { p.Kill(); p.WaitForExit(5000); } } catch (InvalidOperationException) { } }
    }

    static string Scan(string dir)
    {
        string report = Path.Combine(dir, "report.txt");
        Stopwatch sw = Stopwatch.StartNew();
        Process p = Start(scanner, "--out \"" + report + "\"", dir);
        StringBuilder log = new StringBuilder();
        p.OutputDataReceived += delegate (object s, DataReceivedEventArgs e) { lock (log) log.AppendLine(e.Data); };
        p.BeginOutputReadLine();
        bool done = p.WaitForExit(ScanLimit);
        if (done) p.WaitForExit(); else p.Kill();
        Check("сканер завершился вовремя: " + sw.ElapsedMilliseconds + " мс", done && p.ExitCode == 0);
        Console.WriteLine(log);
        Check("отчёт не пустой", File.Exists(report));
        return File.Exists(report) ? File.ReadAllText(report) : "";
    }

    static void Expect(string h, bool want, string text) { Check((want ? "найдено: " : "нет ложного: ") + text, h.Length > 0 && h.Contains(text) == want); }

    static void Check(string name, bool ok)
    {
        if (!ok) failed++;
        Console.WriteLine((ok ? "  ok    " : "  FAIL  ") + name);
    }

    static readonly string[] InGame =
    {
        "В памяти игры есть скрытая DLL", "В игре работает код без файла", "В игре работает DLL, скрытая из списка", "Функции игры перехвачены кодом без файла",
        "Minecraft прячет окно от записи экрана", "В игру загружена DLL чита", "В памяти игры есть классы с названиями функций читов"
    };

    // ---- сценарии

    static void Scenario(bool dirty)
    {
        Console.WriteLine("== " + (dirty ? "dirty" : "clean"));
        string dir = Path.Combine(root, dirty ? "dirty" : "clean"), self = Process.GetCurrentProcess().MainModule.FileName;
        string bin = Path.Combine(dir, "jre", "bin"), mods = Path.Combine(dir, "game dir", "mods"), fake = Path.Combine(bin, "javaw.exe");
        Directory.CreateDirectory(bin);
        Directory.CreateDirectory(mods);
        File.Copy(self, fake);
        Jar(Path.Combine(mods, "sodium-like.jar"), "net/example/render/Chunk.class", "assets/scaffolding.json");
        List<Process> run = new List<Process>();
        TcpListener l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        try
        {
            string args = "--gameDir \"" + Path.Combine(dir, "game dir") + "\" --accessToken " + Token;
            if (dirty)
            {
                string cheat = Path.Combine(dir, "qwerty.dll"), plain = Path.Combine(dir, "plain.dll"), part = Path.Combine(dir, "III-client", "part.dll");
                File.Copy(self, plain);
                Directory.CreateDirectory(Path.GetDirectoryName(part));
                File.Copy(self, part);
                File.WriteAllBytes(cheat, File.ReadAllBytes(self).Concat(Encoding.ASCII.GetBytes("\0JNI_GetCreatedJavaVMs\0net/minecraft/client\0.?AVTriggerBot@features@@\0")).ToArray());
                Jar(Path.Combine(mods, "helper.jar"), "a/b/modules/KillAura.class");
                args = "\"-javaagent:" + Path.Combine(dir, "agent.jar") + "\" " + args + " --dll \"" + cheat + "|" + plain + "|" + part + "\" --port " + ((IPEndPoint)l.LocalEndpoint).Port;
            }
            Process g = StartGame(fake, args);
            run.Add(g);
            if (dirty)
            {
                string steam = Path.Combine(dir, "steam.exe");
                File.Copy(self, steam);
                run.Add(Start(steam, "reader " + g.Id, null));
                Thread.Sleep(700);
            }
            string h = Scan(dir);
            Check("игра найдена", h.Contains("Игра запущена: javaw.exe"));
            Check("токен сессии не попал в отчёт", !h.Contains(Token));
            Check("чистый мод прочитан из --gameDir", h.Contains("sodium-like.jar   SHA-1"));
            Check("нет упавших проверок", h.Length > 0 && !h.Contains("не выполнена"));
            foreach (string s in InGame.Where(x => !x.Contains("скрытая из списка"))) Expect(h, dirty, s);
            Expect(h, dirty, "GetKeyState (user32.dll)");
            Expect(h, dirty, "C++ TriggerBot");
            Expect(h, dirty, "В игру загружена неизвестная DLL: plain.dll");
            Expect(h, dirty, "В игру загружена DLL из папки известного чита: part.dll");
            Expect(h, dirty, "Файл похож на чит для Minecraft: qwerty.dll");
            Expect(h, dirty, "Остались файлы известного чита: III-client");
            Expect(h, dirty, "Игра запущена с подключённым агентом");
            Expect(h, dirty, "В моде найдены признаки чита");
            Expect(h, dirty, "Программа может менять память игры: steam.exe");
            Expect(h, dirty, "Программа выдаёт себя за другую: steam.exe");
            Expect(h, dirty, "Игра подключена к локальному адресу 127.0.0.1");
            Check("чат, ссылка и текстура не считаются классами", !h.Contains("he uses killaura") && !h.Contains("wiki/a/killaura") && !h.Contains("killaura.png"));
        }
        finally { Kill(run); l.Stop(); }
    }

    // Настоящая Java с окном и OpenGL: новые проверки не должны ругаться на JIT и драйвер.
    static void RealJava()
    {
        Console.WriteLine("== real java");
        string dir = Path.Combine(root, "real");
        Directory.CreateDirectory(Path.Combine(dir, "mods"));
        Process g = StartGame(java, "-Dsun.java2d.opengl=true -cp \"" + relay + "\" RealGame --gameDir \"" + dir + "\"");
        try
        {
            string h = Scan(dir);
            Check("игра найдена", h.Contains("Игра запущена: java"));
            foreach (string s in InGame) Expect(h, false, s);
            Expect(h, false, "В игре есть поток, код которого уже удалён");
            Expect(h, false, "Функции игры перехватила неподписанная DLL");
            Expect(h, false, "В игру загружена неизвестная DLL");
        }
        finally { Kill(new[] { g }); }
    }

    // Отправка прямо в Discord. Настоящий канал тесты не трогают: его роль играет локальный сервер.
    static void Hook()
    {
        Console.WriteLine("== hook");
        string dir = Path.Combine(root, "hook"), bin = Path.Combine(dir, "jre", "bin"), fake = Path.Combine(bin, "javaw.exe"), flag = Path.Combine(dir, "inject.flag");
        Directory.CreateDirectory(bin);
        Directory.CreateDirectory(Path.Combine(dir, "mods"));
        Directory.CreateDirectory(Path.Combine(dir, "logs"));
        File.Copy(Process.GetCurrentProcess().MainModule.FileName, fake);
        int port = FreePort();
        string url = "http://localhost:" + port + "/api/webhooks/1/test";
        int limited = 0;
        HttpListener d = new HttpListener();
        d.Prefixes.Add("http://localhost:" + port + "/");
        d.Start();
        new Thread(delegate ()
        {
            try
            {
                while (true)
                {
                    HttpListenerContext x = d.GetContext();
                    using (StreamReader s = new StreamReader(x.Request.InputStream, Encoding.UTF8))
                    {
                        string body = s.ReadToEnd();
                        // Первый запрос получает «слишком часто», как это бывает у настоящего Discord.
                        if (limited++ == 0) { x.Response.StatusCode = 429; x.Response.AddHeader("Retry-After", "0.6"); x.Response.Close(); continue; }
                        lock (discord) discord.Add(x.Request.HttpMethod + " " + x.Request.RawUrl + "\n" + body);
                    }
                    byte[] a = Encoding.UTF8.GetBytes(x.Request.RawUrl.Contains("wait=true") ? "{\"author\":{\"id\":\"9\"},\"id\":\"777\"}" : "");
                    if (a.Length == 0) x.Response.StatusCode = 204; else x.Response.OutputStream.Write(a, 0, a.Length);
                    x.Response.Close();
                }
            }
            catch (HttpListenerException) { }
            catch (ObjectDisposedException) { }
        }) { IsBackground = true }.Start();
        List<Process> run = new List<Process>();
        try
        {
            Check("ничего серьёзного: в канал не пишем", Start(scanner, "--demo " + url + " none", dir).StandardOutput.ReadToEnd().Trim() == "SENT False" && discord.Count == 0);
            Check("много находок: ушло после ожидания", Start(scanner, "--demo " + url + " many", dir).StandardOutput.ReadToEnd().Trim() == "SENT True" && discord.Count == 1);
            string m = discord.Count > 0 ? discord[0] : "";
            Match text = Regex.Match(m, "\"description\":\"((?:[^\"\\\\]|\\\\.)*)\"");
            Check("сообщение влезает в пределы Discord: " + text.Groups[1].Length, text.Success && text.Groups[1].Length < 4096 && m.Contains("И ещё "));
            Check("красные находки идут первыми", m.IndexOf("Находка \\\\*1\\\\*") > 0 && !m.Contains("Находка \\\\*0\\\\*"));
            Check("есть причина и путь без имени пользователя", m.Contains("Почему: ддд") && m.Contains("%USERPROFILE%\\\\Desktop\\\\file1.dll") && !m.Contains("RealName"));
            Check("упоминания и ссылки обезврежены", m.Contains("\"parse\":[]") && !m.Contains("http://evil"));

            Process g = StartGame(fake, "--username RealNick --gameDir \"" + dir + "\" --accessToken " + Token + " --flag \"" + flag + "\"");
            run.Add(g);
            File.WriteAllLines(Path.Combine(dir, "logs", "latest.log"), new[]
            {
                "[09:00:00] [Render thread/INFO]: Connecting to old.example.test, 25565",
                "[09:19:17] [Render thread/INFO]: Connecting to play.example.test, 25570",
                "[09:20:00] [Render thread/INFO]: [System] [CHAT] <hacker> Connecting to fake.example.test, 1",
                "[09:20:01] [Render thread/INFO]: Connecting to later"
            });
            lock (discord) discord.Clear();
            Process w = Start(scanner, "--watch " + url + " OtherNick 4821-1 15", dir);
            run.Add(w);
            string line = w.StandardOutput.ReadLine();
            Check("наблюдение началось без своего сервера: " + line, line == "WATCHING");
            Check("в канале одно сообщение о состоянии", Said(3, "PATCH /api/webhooks/1/test/messages/777", "идёт до", "запущен"));
            Check("видна подмена ника", Said(1, "OtherNick", "в игре RealNick"));
            Check("сервер взят из лога, чат его не подменяет", Said(1, "play.example.test:25570", "сейчас не подключён"));
            File.WriteAllText(flag, "1");
            Check("находка: что и почему", Said(8, "POST /api/webhooks/1/test\n", "код без файла", "Почему: ", "RealNick", "play.example.test:25570"));
            Kill(new[] { g });
            Check("закрытие игры видно в том же сообщении", Said(6, "PATCH", "закрыт в", "с другого ПК"));
            Check("наблюдение закончилось само", Said(20, "PATCH", "закончено в") && w.WaitForExit(8000));
            lock (discord)
            {
                Check("новых сообщений о состоянии не было", discord.Count(x => x.StartsWith("POST") && x.Contains("wait=true")) == 1);
                Check("в сообщениях нет токена и имени пользователя", !discord.Any(x => x.Contains(Token) || x.Contains("\\\\Users\\\\")));
            }
        }
        finally { Kill(run); d.Close(); }
    }

    static readonly List<string> discord = new List<string>();

    static string Post(string url, string body)
    {
        HttpWebRequest r = (HttpWebRequest)WebRequest.Create(url);
        r.Method = "POST";
        r.ContentType = "application/x-www-form-urlencoded";
        r.Timeout = 5000;
        using (StreamWriter w = new StreamWriter(r.GetRequestStream())) w.Write(body);
        try { using (StreamReader s = new StreamReader(r.GetResponse().GetResponseStream(), Encoding.UTF8)) return s.ReadToEnd(); }
        catch (WebException e)
        {
            HttpWebResponse a = e.Response as HttpWebResponse;
            if (a == null) throw;
            using (a) return "HTTP " + (int)a.StatusCode;
        }
    }

    static string NewCode(string url, string nick, string hours)
    {
        return Regex.Match(Post(url + "/", "password=test-password&nick=" + nick + "&hours=" + hours), "class=code>([A-Z0-9]{6}-[1-3])<").Groups[1].Value;
    }

    static bool Said(int seconds, params string[] parts)
    {
        for (int i = 0; i < seconds * 10; i++)
        {
            lock (discord) if (discord.Any(m => parts.All(m.Contains))) return true;
            Thread.Sleep(100);
        }
        return false;
    }

    static int FreePort()
    {
        TcpListener l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int p = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return p;
    }

    static void Watching()
    {
        Console.WriteLine("== watch");
        string dir = Path.Combine(root, "watch"), bin = Path.Combine(dir, "jre", "bin"), fake = Path.Combine(bin, "javaw.exe"), flag = Path.Combine(dir, "inject.flag");
        Directory.CreateDirectory(bin);
        Directory.CreateDirectory(Path.Combine(dir, "mods"));
        File.Copy(Process.GetCurrentProcess().MainModule.FileName, fake);
        int hook = FreePort(), port = FreePort();
        string url = "http://127.0.0.1:" + port;
        HttpListener d = new HttpListener();
        d.Prefixes.Add("http://localhost:" + hook + "/");
        d.Start();
        Thread t = new Thread(delegate ()
        {
            try
            {
                while (true)
                {
                    HttpListenerContext x = d.GetContext();
                    using (StreamReader s = new StreamReader(x.Request.InputStream, Encoding.UTF8)) lock (discord) discord.Add(s.ReadToEnd());
                    x.Response.StatusCode = 204;
                    x.Response.Close();
                }
            }
            catch (HttpListenerException) { }
            catch (ObjectDisposedException) { }
        }) { IsBackground = true };
        t.Start();
        File.WriteAllText(Path.Combine(dir, "relay.properties"), "webhook=http://localhost:" + hook + "/x\npassword=test-password\nbind=127.0.0.1\nport=" + port + "\n");
        List<Process> run = new List<Process>();
        try
        {
            Process r = Start(java, "-Dsilence=4 -cp \"" + relay + "\" LarpRelay \"" + dir + "\"", null);
            run.Add(r);
            r.StandardOutput.ReadLine();
            Check("неверный пароль не даёт код", Post(url + "/", "password=nope&nick=Tester&hours=2") == "HTTP 403");
            string code = NewCode(url, "Tester", "2");
            Check("код получен: " + code, code.EndsWith("-2"));
            Check("чужой ник не подходит", Post(url + "/api/start", "nick=Other&code=" + code) == "HTTP 403");
            Check("событие без сеанса отклонено", Post(url + "/api/event", "session=abc&kind=found&text=x") == "HTTP 403");

            string args = "--gameDir \"" + dir + "\" --accessToken " + Token;
            Process g = StartGame(fake, args + " --flag \"" + flag + "\"");
            run.Add(g);
            Process w = Start(scanner, "--watch " + url + " Tester " + code + " 24", dir);
            run.Add(w);
            string line = w.StandardOutput.ReadLine();
            Check("наблюдение началось: " + line, line == "WATCHING");
            Check("в Discord пришло начало", Said(5, "Tester: Наблюдение началось"));
            Check("код второй раз не подходит", Post(url + "/api/start", "nick=Tester&code=" + code) == "HTTP 403");
            Thread.Sleep(3000);
            lock (discord) Check("пока игра чистая, тревог нет", !discord.Any(m => m.Contains("Tester: Найден")));

            File.WriteAllText(flag, "1");
            Check("замечен код без файла", Said(8, "Tester: Найден", "код без файла"));
            Check("замечен перехват функций", Said(8, "Tester: Найден", "перехвачены кодом без файла"));
            Check("замечена скрытая DLL", Said(5, "Tester: Найден", "скрытая DLL"));
            Check("замечено скрытое окно", Said(5, "Tester: Найден", "прячет окно"));
            Kill(new[] { g });
            Check("замечено закрытие игры", Said(5, "Tester: Minecraft на этом ПК закрыт"));
            run.Add(StartGame(fake, "\"-javaagent:C:\\x\\agent.jar\" " + args));
            Check("замечен новый запуск игры", Said(6, "Tester: Minecraft снова запущен"));
            Check("замечен агент в новом запуске", Said(5, "Tester: Стоит проверить", "агентом"));
            Check("наблюдение закончилось само", Said(25, "Tester: Наблюдение закончено") && w.WaitForExit(5000));
            Console.WriteLine("        " + w.StandardOutput.ReadToEnd().Trim());

            string c2 = NewCode(url, "Silent", "1"), s2 = Post(url + "/api/start", "nick=Silent&game=1&text=ok&code=" + c2).Substring(3);
            Check("замечена пропажа сигнала", Said(10, "Silent: Сигнал пропал"));
            Post(url + "/api/beat", "session=" + s2);
            Check("замечено возвращение сигнала", Said(5, "Silent: Сигнал вернулся"));
            Post(url + "/api/event", "session=" + s2 + "&kind=doubt&text=" + Uri.EscapeDataString("@everyone \"[x](http://evil)\" \\"));
            Check("разметка и упоминания обезврежены", Said(5, "Silent: Стоит проверить", "\\\\@everyone", "\"parse\":[]"));
            lock (discord) Check("в сообщениях нет токена и путей пользователя", !discord.Any(m => m.Contains(Token) || m.Contains("Users")));
        }
        finally { Kill(run); d.Close(); }
    }
}
