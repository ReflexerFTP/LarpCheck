using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace LarpCheck
{
    static class Report
    {
        public static readonly string[] Group = { "Справка", "Слабые", "Проверить", "Серьёзно" };

        public static string Verdict(ScanContext c)
        {
            if (c.Findings.Any(f => f.Severity == Severity.High)) return "Есть серьёзные признаки";
            if (c.Findings.Any(f => f.Severity == Severity.Medium)) return "Есть что проверить вручную";
            return "Явных признаков не найдено";
        }

        public static string VerdictHint(ScanContext c)
        {
            if (c.Findings.Any(f => f.Severity == Severity.High)) return "Проверьте каждый красный пункт. Сам по себе он ещё не доказывает чит.";
            if (c.Findings.Any(f => f.Severity == Severity.Medium)) return "Этого мало для бана. Разберите пункты с игроком и сверьте с записью боя.";
            return "Это не гарантия: скрытый приватный чит или второй ПК программа может не увидеть.";
        }

        public static string SelfHash()
        {
            using (SHA256 h = SHA256.Create())
            using (FileStream s = new FileStream(Process.GetCurrentProcess().MainModule.FileName, FileMode.Open, FileAccess.Read, FileShare.Read))
                return BitConverter.ToString(h.ComputeHash(s)).Replace("-", "").ToLowerInvariant();
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        static extern ulong GetTickCount64();

        // Сведения о самой проверке показываются в «Справке» вместе с остальными пунктами.
        public static void AddSummary(ScanContext c)
        {
            Finding f = c.Add(Severity.Info, "Проверка", "Сведения о проверке", "Сверьте SHA-256 с тем, что указан на странице релиза.", null, c.Now);
            f.Items.Add("Версия " + typeof(Report).Assembly.GetName().Version.ToString(3));
            f.Items.Add("SHA-256 " + SelfHash());
            f.Items.Add("Windows запущена " + c.Now.AddMilliseconds(-(double)GetTickCount64()).ToString("dd.MM.yyyy HH:mm"));
            f.Items.Add("Права администратора: " + (c.IsAdmin ? "да" : "нет"));
            f.Items.Add("Выполнено: " + string.Join(", ", c.Done));
            f.Items.AddRange(c.Notes);
        }

        public static string Text(ScanContext c)
        {
            StringBuilder b = new StringBuilder();
            b.AppendLine("LarpCheck: " + Verdict(c)).AppendLine();
            b.AppendLine("Ник: " + c.Nick);
            b.AppendLine("Код модератора: " + (c.Code.Length > 0 ? c.Code : "не указан"));
            b.AppendLine("Время на ПК: " + c.Now.ToString("dd.MM.yyyy HH:mm:ss"));
            for (int s = 3; s >= 0; s--)
            {
                Finding[] list = c.Findings.Where(f => (int)f.Severity == s).ToArray();
                if (list.Length == 0) continue;
                b.AppendLine().AppendLine("=== " + Group[s] + " (" + list.Length + ")");
                foreach (Finding f in list)
                {
                    b.AppendLine().AppendLine(f.Title);
                    if (!string.IsNullOrEmpty(f.Detail)) b.AppendLine("  " + f.Detail);
                    if (!string.IsNullOrEmpty(f.Path)) b.AppendLine("  " + f.Path);
                    if (f.Time.HasValue) b.AppendLine("  " + f.Time.Value.ToString("dd.MM.yyyy HH:mm:ss"));
                    foreach (string i in f.Items) b.AppendLine("    - " + i);
                }
            }
            return b.ToString();
        }

        public static string FileName(ScanContext c)
        {
            string nick = new string(c.Nick.Where(x => char.IsLetterOrDigit(x) || x == '_').ToArray());
            return "LarpCheck_" + nick + "_" + c.Now.ToString("yyyy-MM-dd_HH-mm") + ".txt";
        }
    }
}
