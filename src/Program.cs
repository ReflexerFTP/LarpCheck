using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;

[assembly: AssemblyTitle("LarpCheck")]
[assembly: AssemblyProduct("LarpCheck")]
[assembly: AssemblyDescription("Проверка ПК на читы Minecraft с согласия игрока")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: AssemblyFileVersion("1.1.0.0")]

namespace LarpCheck
{
    static class Program
    {
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int pid);

        [STAThread]
        static int Main(string[] args)
        {
#if TESTMODE
            // Только в тестовой сборке: в обычной версии нет запуска без окна и согласия.
            if (args.Length == 2 && args[0] == "--out")
            {
                Console.OutputEncoding = new UTF8Encoding(false);
                Stopwatch sw = Stopwatch.StartNew();
                ScanContext c = Scanner.Run("test", "test", delegate (int i, int n, string m) { Console.WriteLine(sw.ElapsedMilliseconds + " ms  " + m); });
                Console.WriteLine(sw.ElapsedMilliseconds + " ms  end");
                File.WriteAllText(args[1], Report.Text(c), new UTF8Encoding(false));
                return 0;
            }
            if (args.Length == 2 && args[0] == "--shot") { Shots.Take(args[1]); return 0; }
            // --demo вебхук none|many: отправка выдуманных находок в поддельный Discord.
            if (args.Length == 3 && args[0] == "--demo")
            {
                ScanContext c = new ScanContext { Nick = "@everyone [x](http://evil.test)", Code = "4821" };
                c.Add(Severity.Low, "Тест", "Слабый признак", "Он остаётся в программе.", null, null);
                for (int i = 0; args[2] == "many" && i < 30; i++)
                    c.Add(i % 2 == 0 ? Severity.Medium : Severity.High, "Тест", "Находка *" + i + "*", new string('д', 300), "C:\\Users\\RealName\\Desktop\\file" + i + ".dll", DateTime.Now).Items.Add("http://evil.test/`x`");
                Console.WriteLine("SENT " + new Discord(args[1]).Report(c));
                return 0;
            }
            // --watch адрес ник код секунды: наблюдение без окна для автоматических тестов.
            if (args.Length == 5 && args[0] == "--watch")
            {
                Console.OutputEncoding = new UTF8Encoding(false);
                Watcher.TickMs = 1500;
                Watcher.BeatMs = 1000;
                Watcher.TestSeconds = int.Parse(args[4]);
                Watcher w = new Watcher(Scanner.Run(args[2], args[3], delegate { }), WatchCode.Hours(args[3]), args[1].Contains("/api/webhooks/") ? (Channel)new Discord(args[1]) : new Relay(args[1]));
                System.Threading.ManualResetEvent end = new System.Threading.ManualResetEvent(false);
                w.Finished += delegate { end.Set(); };
                try { w.Start(); } catch (InvalidOperationException e) { Console.WriteLine("REFUSED " + e.Message); return 3; }
                Console.WriteLine("WATCHING");
                TimeSpan cpu = Process.GetCurrentProcess().TotalProcessorTime;
                Stopwatch sw = Stopwatch.StartNew();
                end.WaitOne();
                Console.WriteLine("CPU " + ((Process.GetCurrentProcess().TotalProcessorTime - cpu).TotalMilliseconds / sw.ElapsedMilliseconds * 100).ToString("0") + "% of one core");
                return 0;
            }
#endif
            // Программа уже работает: показываем её окно вместо второй копии.
            bool fresh;
            System.Threading.EventWaitHandle show = new System.Threading.EventWaitHandle(false, System.Threading.EventResetMode.AutoReset, "Local\\LarpCheck.Show", out fresh);
            if (!fresh) { AllowSetForegroundWindow(-1); show.Set(); return 0; }
            Application app = new Application();
            Ui ui = new Ui();
            System.Threading.ThreadPool.RegisterWaitForSingleObject(show, delegate { ui.Window.Dispatcher.BeginInvoke(new Action(ui.Reopen)); }, null, -1, false);
            app.SessionEnding += delegate { ui.SessionEnding(); };
            app.Run(ui.Window);
            GC.KeepAlive(show);
            return 0;
        }
    }

    // Строка списка результатов. Свойства нужны для привязок в main.xaml.
    class Row
    {
        public string Title { get; set; }
        public string Detail { get; set; }
        public string Path { get; set; }
        public string Items { get; set; }
        public string Time { get; set; }
        public bool Open { get; set; }
        public bool HasPath { get { return !string.IsNullOrEmpty(Path); } }
        public bool HasItems { get { return Items.Length > 0; } }
        public bool CanShow { get; set; }

        public Row(Finding f)
        {
            Title = f.Title;
            Detail = f.Detail;
            Path = f.Path;
            Items = string.Join("\n", f.Items);
            Time = f.Time.HasValue ? f.Time.Value.ToString("dd.MM HH:mm") : "";
            CanShow = HasPath && (File.Exists(Path) || Directory.Exists(Path));
        }
    }

    class Ui
    {
        public readonly Window Window;
        ScanContext result;
        Watcher watcher;
        Channel channel;
        int hours;          // 0: только разовая проверка
        bool leaving;
        System.Windows.Forms.NotifyIcon tray;
        readonly System.Windows.Threading.DispatcherTimer clock = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };

        T Get<T>(string name) where T : class { return (T)Window.FindName(name); }

        public Ui()
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("main.xaml"))
                Window = (Window)XamlReader.Load(s);

            Get<Button>("Min").Click += delegate { Window.WindowState = WindowState.Minimized; };
            Get<Button>("Quit").Click += delegate { Window.Close(); };
            Get<Button>("Go").Click += delegate { TryStart(); };
            Get<Button>("Save").Click += delegate { Save(); };
            Get<Button>("Again").Click += delegate { Get<CheckBox>("Agree").IsChecked = false; Hint(""); Show("StartView"); };
            Get<Button>("WatchYes").Click += delegate
            {
                if (Get<CheckBox>("AgreeWatch").IsChecked == true) Scan(); else Get<TextBlock>("WatchHint").Text = "Поставьте галочку";
            };
            Get<Button>("WatchNo").Click += delegate { hours = 0; Scan(); };
            Get<Button>("StripButton").Click += delegate { if (watcher != null && watcher.Running) AskStop(); else if (hours > 0) StartWatch(); else SendReport(); };
            clock.Tick += delegate { Tick(); };
            Window.Closing += delegate (object s, CancelEventArgs e)
            {
                if (leaving || watcher == null || !watcher.Running) return;
                // Крестик только убирает окно: наблюдение идёт дальше, значок остаётся в трее.
                // Всплывающих уведомлений нет: они мешали бы в бою. Об этом сказано в соглашении.
                e.Cancel = true;
                Window.Hide();
            };
            Window.Closed += delegate { DropTray(); };
            for (int i = 0; i < 4; i++)
            {
                int s = i;
                Get<RadioButton>("Tab" + i).Checked += delegate { Fill(s); };
            }
            Get<ItemsControl>("List").AddHandler(Button.ClickEvent, new RoutedEventHandler(ShowInFolder));
            // Развёрнутое окно без рамки Windows выходит за край экрана.
            Window.StateChanged += delegate { Get<Grid>("Root").Margin = new Thickness(Window.WindowState == WindowState.Maximized ? 7 : 0); };
            Window.Loaded += delegate { Get<TextBox>("Nick").Focus(); };
            Consent(Channel.Webhook().Length > 0);
        }

        // Игрок должен знать об отправке до того, как поставит галочку.
        public void Consent(bool sends)
        {
            if (!sends) return;
            Get<TextBlock>("Privacy").Text = "Историю браузера, пароли, переписку и фото не открывает и ничего не меняет. Если что-то найдётся, модераторы сразу получат в Discord ваш ник, адрес сервера из игры и список находок с путями к файлам.";
            Get<CheckBox>("Agree").Content = "Это мой ПК, я согласен на проверку и отправку находок";
        }

        public void Show(string view)
        {
            foreach (string v in new[] { "StartView", "AgreeView", "ScanView", "ResultView" })
                Get<FrameworkElement>(v).Visibility = v == view ? Visibility.Visible : Visibility.Collapsed;
        }

        void Hint(string text) { Get<TextBlock>("Hint").Text = text; }

        void TryStart()
        {
            string nick = Get<TextBox>("Nick").Text.Trim(), code = Get<TextBox>("Code").Text.Trim();
            if (nick.Length == 0) { Hint("Введите ник"); Get<TextBox>("Nick").Focus(); return; }
            if (Get<CheckBox>("Agree").IsChecked != true) { Hint("Нужно согласие на проверку"); return; }
            Hint("");
            hours = WatchCode.Hours(code);
            if (hours > 0 && !Channel.Ready) { Hint("В этой сборке наблюдение не настроено"); return; }
            if (hours > 0) { Agreement(hours); return; }
            Scan();
        }

        public void Agreement(int h)
        {
            string t = WatchCode.Text(h);
            Get<TextBlock>("AgreeTime").Text = "После проверки LarpCheck ещё " + t + " будет следить за Minecraft в фоне. В трее всё это время виден его значок, всплывающих уведомлений не будет.";
            Get<TextBlock>("AgreeStop").Text = "Откройте LarpCheck через значок в трее или запустите его ещё раз и нажмите «Остановить». Модераторы об этом узнают. Через " + t + " программа закроется сама, в автозапуск она не добавляется.";
            Get<CheckBox>("AgreeWatch").IsChecked = false;
            Get<TextBlock>("WatchHint").Text = "";
            Show("AgreeView");
        }

        void Scan()
        {
            string nick = Get<TextBox>("Nick").Text.Trim(), code = Get<TextBox>("Code").Text.Trim();
            Progress(0, 1, "Подготовка");
            Show("ScanView");

            BackgroundWorker w = new BackgroundWorker { WorkerReportsProgress = true };
            w.DoWork += delegate (object s, DoWorkEventArgs e)
            {
                e.Result = Scanner.Run(nick, code, delegate (int i, int n, string m) { w.ReportProgress(0, new object[] { i, n, m }); });
            };
            w.ProgressChanged += delegate (object s, ProgressChangedEventArgs e)
            {
                object[] a = (object[])e.UserState;
                Progress((int)a[0], (int)a[1], (string)a[2]);
            };
            w.RunWorkerCompleted += delegate (object s, RunWorkerCompletedEventArgs e)
            {
                if (e.Error != null) { Hint("Ошибка: " + e.Error.Message); Show("StartView"); return; }
                Results((ScanContext)e.Result);
                Get<Border>("Strip").Visibility = Visibility.Collapsed;
                channel = Channel.Ready ? Channel.Open() : null;
                if (hours > 0) StartWatch(); else SendReport();
            };
            w.RunWorkerAsync();
        }

        public void Progress(int i, int n, string text)
        {
            Get<TextBlock>("Step").Text = text;
            Get<TextBlock>("Count").Text = n > 1 ? (i + 1) + " из " + n : "";
            Get<Border>("Bar").Width = Get<StackPanel>("ScanView").Width * i / n;
        }

        public void Results(ScanContext c)
        {
            result = c;
            Get<TextBlock>("Verdict").Text = Report.Verdict(c);
            Get<TextBlock>("VerdictHint").Text = Report.VerdictHint(c);
            Get<TextBlock>("Meta").Text = c.Nick + (c.Code.Length > 0 ? "  ·  код " + c.Code : "  ·  без кода") + "  ·  " + c.Now.ToString("dd.MM.yyyy HH:mm:ss");
            TextBlock partial = Get<TextBlock>("Partial");
            partial.Text = c.Notes.Count > 0 ? "Часть данных прочитать не удалось, подробности в «Справке»." : "";
            partial.Visibility = c.Notes.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

            int first = -1;
            for (int s = 3; s >= 0; s--)
            {
                int n = c.Findings.Count(f => (int)f.Severity == s);
                RadioButton t = Get<RadioButton>("Tab" + s);
                t.IsChecked = false;
                t.Content = Report.Group[s] + "  " + n;
                t.IsEnabled = n > 0;
                if (first < 0 && n > 0) first = s;
            }
            if (first >= 0) Get<RadioButton>("Tab" + first).IsChecked = true;
            Show("ResultView");
        }

        // Разовая проверка: если что-то нашлось, итог уходит в Discord.
        void SendReport()
        {
            Discord d = channel as Discord;
            if (d == null || Channel.Worth(result.Findings).Count == 0) return;
            Strip("Отправляю находки модераторам…", null);
            BackgroundWorker b = new BackgroundWorker();
            b.DoWork += delegate { d.Report(result); };
            b.RunWorkerCompleted += delegate (object s, RunWorkerCompletedEventArgs e)
            {
                WebException w = e.Error as WebException;
                if (e.Error == null) Strip("Находки отправлены модераторам.", null);
                else Strip("Находки не отправлены. " + (w != null ? Discord.Why(w) : e.Error.Message), "Повторить");
            };
            b.RunWorkerAsync();
        }

        void StartWatch()
        {
            Strip("Подключаюсь к модераторам…", null);
            Get<Button>("Again").IsEnabled = false;
            Watcher w = new Watcher(result, hours, channel);
            w.Finished += delegate { Window.Dispatcher.BeginInvoke(new Action(WatchEnded)); };
            BackgroundWorker b = new BackgroundWorker();
            b.DoWork += delegate { w.Start(); };
            b.RunWorkerCompleted += delegate (object s, RunWorkerCompletedEventArgs e)
            {
                if (e.Error != null)
                {
                    Strip("Наблюдение не началось. " + e.Error.Message, "Повторить");
                    Get<Button>("Again").IsEnabled = true;
                    return;
                }
                watcher = w;
                MakeTray();
                clock.Start();
                Tick();
            };
            b.RunWorkerAsync();
        }

        public void Strip(string text, string button)
        {
            Get<Border>("Strip").Visibility = Visibility.Visible;
            Get<TextBlock>("StripText").Text = text;
            Button b = Get<Button>("StripButton");
            b.Visibility = button == null ? Visibility.Collapsed : Visibility.Visible;
            b.Content = button;
        }

        public static string LeftText(TimeSpan t) { return "осталось " + (int)t.TotalHours + " ч " + t.Minutes.ToString("00") + " мин"; }

        void Tick()
        {
            if (watcher == null || !watcher.Running) return;
            string left = LeftText(watcher.Left);
            Strip("Наблюдение идёт, " + left + ". Окно можно закрыть, наблюдение продолжится.", "Остановить");
            if (tray != null) tray.Text = "LarpCheck: наблюдение, " + left;
        }

        void AskStop()
        {
            if (MessageBox.Show("Остановить наблюдение? Модераторы об этом узнают.", "LarpCheck", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
                watcher.Stop("Кнопкой в программе");
        }

        void WatchEnded()
        {
            clock.Stop();
            Strip("Наблюдение закончено. Программу можно закрыть.", null);
            if (Window.IsVisible) { DropTray(); return; }
            leaving = true;
            Window.Close();
        }

        void MakeTray()
        {
            System.Windows.Forms.ContextMenuStrip m = new System.Windows.Forms.ContextMenuStrip();
            m.Items.Add("Открыть", null, delegate { Reopen(); });
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico"))
                tray = new System.Windows.Forms.NotifyIcon { Icon = new System.Drawing.Icon(s, System.Windows.Forms.SystemInformation.SmallIconSize), Text = "LarpCheck", ContextMenuStrip = m, Visible = true };
            tray.DoubleClick += delegate { Reopen(); };
        }

        public void Reopen()
        {
            Window.Show();
            Window.WindowState = WindowState.Normal;
            Window.Activate();
        }

        void DropTray()
        {
            if (tray == null) return;
            tray.Visible = false;
            tray.Dispose();
            tray = null;
        }

        // Windows завершает сеанс: предупреждаем модераторов, что это не принудительное закрытие.
        public void SessionEnding()
        {
            if (watcher == null || !watcher.Running) return;
            leaving = true;
            watcher.Stop("Выключение ПК или выход из Windows");
            for (int i = 0; i < 30 && watcher.Running; i++) System.Threading.Thread.Sleep(100);
        }

        void Fill(int severity)
        {
            if (result == null) return;
            List<Row> rows = result.Findings.Where(f => (int)f.Severity == severity).Select(f => new Row(f)).ToList();
            if (severity == 3 && rows.Count > 0) rows[0].Open = true;
            Get<ItemsControl>("List").ItemsSource = rows;
            Get<ScrollViewer>("Scroll").ScrollToTop();
        }

        void ShowInFolder(object sender, RoutedEventArgs e)
        {
            Button b = e.OriginalSource as Button;
            string path = b != null ? b.Tag as string : null;
            if (!string.IsNullOrEmpty(path) && path.IndexOf('"') < 0) Process.Start("explorer.exe", "/select,\"" + path + "\"");
        }

        void Save()
        {
            Microsoft.Win32.SaveFileDialog d = new Microsoft.Win32.SaveFileDialog
            {
                FileName = Report.FileName(result), Filter = "Текст (*.txt)|*.txt",
                InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)
            };
            if (d.ShowDialog(Window) != true) return;
            try { File.WriteAllText(d.FileName, Report.Text(result), new UTF8Encoding(true)); }
            catch (IOException e) { MessageBox.Show(Window, e.Message, "LarpCheck"); }
            catch (UnauthorizedAccessException e) { MessageBox.Show(Window, e.Message, "LarpCheck"); }
        }
    }

#if TESTMODE
    // Снимки экранов с выдуманными данными.
    static class Shots
    {
        public static void Take(string dir)
        {
            Ui u = new Ui();
            u.Window.ShowInTaskbar = false;
            u.Window.Show();
            Snap(u, dir, "1-start");
            u.Show("ScanView");
            u.Progress(4, 11, "Память игры: 1240 МБ");
            Snap(u, dir, "2-scan");
            u.Results(Demo(true));
            Snap(u, dir, "3-result");
            u.Consent(true);
            u.Show("StartView");
            Snap(u, dir, "7-start-discord");
            u.Results(Demo(true));
            u.Strip("Наблюдение идёт, " + Ui.LeftText(new TimeSpan(1, 58, 0)) + ". Окно можно закрыть, наблюдение продолжится.", "Остановить");
            Snap(u, dir, "5-watch");
            u.Agreement(2);
            Snap(u, dir, "6-agree");
            ((Border)u.Window.FindName("Strip")).Visibility = Visibility.Collapsed;
            u.Results(Demo(false));
            Snap(u, dir, "4-clean");
            u.Window.Close();
        }

        static ScanContext Demo(bool bad)
        {
            ScanContext c = new ScanContext { Nick = "Player123", Code = "4821", Now = new DateTime(2026, 12, 26, 18, 40, 12) };
            DateTime t = new DateTime(2026, 12, 26, 18, 2, 0);
            if (bad)
            {
                c.Add(Severity.High, "Запуски", "Программа выдаёт себя за другую: steam.exe", "Источник: BAM, Prefetch. Ожидалась подпись Valve, а на деле без цифровой подписи.", "C:\\Users\\Player\\Downloads\\steam.exe", t);
                Finding m = c.Add(Severity.High, "Игра", "В памяти игры есть классы с названиями функций читов", "Найдены пути Java-классов. Обычное сообщение в чате так не выглядит, но посмотрите на названия сами.", null, null);
                m.Items.Add("dev/example/modules/combat/KillAura");
                c.Add(Severity.High, "Запуски", "Запуск с диска, которого сейчас нет: loader.exe", "Похоже на вынутую флешку.", "\\Device\\HarddiskVolume9\\loader.exe", t.AddMinutes(-3));
                c.Add(Severity.Medium, "Сеть", "Игра подключена к локальному адресу 127.0.0.1:25566", "", null, null);
            }
            c.Add(Severity.Low, "Запуски", "Стоит проверить программу: launcher.exe", "Без цифровой подписи; лежит вне обычных папок программ.", "C:\\Users\\Player\\AppData\\Roaming\\launcher.exe", t.AddMinutes(-9));
            c.Add(Severity.Info, "Игра", "Игра запущена: javaw.exe (PID 8120)", "Сравните время запуска с временем входа на сервер.", null, t);
            Report.AddSummary(c);
            return c;
        }

        static void Snap(Ui u, string dir, string name)
        {
            u.Window.Dispatcher.Invoke(new Action(delegate { }), System.Windows.Threading.DispatcherPriority.ApplicationIdle);
            FrameworkElement root = (FrameworkElement)u.Window.Content;
            System.Windows.Media.Imaging.RenderTargetBitmap b = new System.Windows.Media.Imaging.RenderTargetBitmap((int)(root.ActualWidth * 1.5), (int)(root.ActualHeight * 1.5), 144, 144, PixelFormats.Pbgra32);
            b.Render(root);
            System.Windows.Media.Imaging.PngBitmapEncoder p = new System.Windows.Media.Imaging.PngBitmapEncoder();
            p.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(b));
            using (FileStream f = File.Create(Path.Combine(dir, name + ".png"))) p.Save(f);
        }
    }
#endif
}
