import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.Writer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Стоит между LarpCheck и Discord. Вебхук хранится только здесь.
 * Модератор получает код на странице сервера, игрок вводит его в LarpCheck.
 */
public final class LarpRelay {
    static final int MAX_BODY = 8192, MAX_EVENTS = 60, MAX_CODES = 500;
    static final long UNUSED = Long.getLong("unused", 20 * 60) * 1000;   // код ждёт игрока
    static final long SILENCE = Long.getLong("silence", 150) * 1000;     // столько можно молчать
    static final int RED = 0xE5534B, YELLOW = 0xF0B849, BLUE = 0x5B9BD5, GREY = 0x6B737B, GREEN = 0x57A773;
    static final SecureRandom RANDOM = new SecureRandom();

    static final class Watch {
        String code, nick, session = "";
        int hours, events;
        long created, until, lastBeat;
        boolean silent;
    }

    final Map<String, Watch> byCode = new HashMap<>();
    final Map<String, Watch> bySession = new HashMap<>();
    final LinkedBlockingQueue<String> outbox = new LinkedBlockingQueue<>(1000);
    final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    final Path state;
    final String webhook, password;

    LarpRelay(Path dir, Properties cfg) {
        state = dir.resolve("state.properties");
        webhook = cfg.getProperty("webhook", "").trim();
        password = cfg.getProperty("password", "").trim();
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args.length > 0 ? args[0] : ".").toAbsolutePath();
        Path file = dir.resolve("relay.properties");
        if (!Files.exists(file)) {
            Files.createDirectories(dir);
            Files.writeString(file, "# Вебхук канала модераторов: Настройки канала -> Интеграции -> Вебхуки\nwebhook=\n"
                    + "# Пароль модераторов для страницы с кодами\npassword=" + random("abcdefghijkmnpqrstuvwxyz23456789", 16) + "\nbind=0.0.0.0\nport=8095\n");
            System.out.println("Создан файл " + file + ". Впишите в него webhook и запустите снова.");
            return;
        }
        Properties cfg = new Properties();
        try (var r = Files.newBufferedReader(file)) { cfg.load(r); }
        LarpRelay relay = new LarpRelay(dir, cfg);
        if (relay.webhook.isEmpty() || relay.password.length() < 8) {
            System.out.println("Заполните webhook и password (не короче 8 символов) в " + file);
            System.exit(1);
        }
        relay.start(cfg.getProperty("bind", "0.0.0.0").trim(), Integer.parseInt(cfg.getProperty("port", "8095").trim()));
    }

    void start(String bind, int port) throws IOException {
        load();
        HttpServer server = HttpServer.create(new InetSocketAddress(bind, port), 50);
        ExecutorService pool = Executors.newFixedThreadPool(16);
        server.setExecutor(pool);
        server.createContext("/", this::handle);
        server.start();
        Thread sender = new Thread(this::sendLoop, "discord");
        sender.setDaemon(true);
        sender.start();
        ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor();
        long step = Math.max(1, Math.min(15, SILENCE / 3000));
        timer.scheduleAtFixedRate(this::check, step, step, TimeUnit.SECONDS);
        System.out.println("LarpRelay работает на порту " + port);
    }

    // ---- запросы

    void handle(HttpExchange x) throws IOException {
        try (x) {
            String path = x.getRequestURI().getPath();
            boolean post = x.getRequestMethod().equals("POST");
            if (path.equals("/") && !post) { page(x, 200, form("")); return; }
            if (!post) { reply(x, 404, "нет такой страницы"); return; }
            byte[] body = x.getRequestBody().readNBytes(MAX_BODY + 1);
            if (body.length > MAX_BODY) { reply(x, 413, "слишком большой запрос"); return; }
            Map<String, String> q;
            try { q = parse(new String(body, StandardCharsets.UTF_8)); }
            catch (IllegalArgumentException e) { reply(x, 400, "непонятный запрос"); return; }
            switch (path) {
                case "/" -> newCode(x, q);
                case "/api/start" -> apiStart(x, q);
                case "/api/beat" -> apiBeat(x, q);
                case "/api/event" -> apiEvent(x, q);
                default -> reply(x, 404, "нет такой страницы");
            }
        } catch (RuntimeException e) {
            System.err.println("Ошибка запроса: " + e);
        }
    }

    void newCode(HttpExchange x, Map<String, String> q) throws IOException {
        boolean ok = MessageDigest.isEqual(q.getOrDefault("password", "").getBytes(StandardCharsets.UTF_8), password.getBytes(StandardCharsets.UTF_8));
        if (!ok) {
            try { Thread.sleep(700); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            page(x, 403, form("<p class=bad>Неверный пароль</p>"));
            return;
        }
        String nick = q.getOrDefault("nick", "").trim(), hours = q.getOrDefault("hours", "");
        if (!nick.matches("[A-Za-z0-9_]{2,16}") || !hours.matches("[1-3]")) {
            page(x, 400, form("<p class=bad>Проверьте ник: латиница, цифры и _, от 2 до 16 символов</p>"));
            return;
        }
        Watch w = new Watch();
        w.nick = nick;
        w.hours = Integer.parseInt(hours);
        w.created = System.currentTimeMillis();
        synchronized (this) {
            if (byCode.size() >= MAX_CODES) { page(x, 503, form("<p class=bad>Слишком много кодов</p>")); return; }
            do w.code = random("ABCDEFGHJKMNPQRSTUVWXYZ23456789", 6) + "-" + hours; while (byCode.containsKey(w.code));
            byCode.put(w.code, w);
            save();
        }
        page(x, 200, form("<p class=code>" + w.code + "</p><p class=muted>Для " + nick + ". Действует " + UNUSED / 60000 + " минут, один раз.</p>"));
    }

    void apiStart(HttpExchange x, Map<String, String> q) throws IOException {
        Watch w;
        synchronized (this) {
            w = byCode.get(q.getOrDefault("code", "").trim());
            if (w == null || !w.session.isEmpty() || !w.nick.equalsIgnoreCase(q.getOrDefault("nick", "").trim())) { reply(x, 403, "код не подходит"); return; }
            w.session = random("abcdefghijklmnopqrstuvwxyz0123456789", 32);
            w.lastBeat = System.currentTimeMillis();
            w.until = w.lastBeat + w.hours * 3600_000L;
            bySession.put(w.session, w);
            save();
        }
        reply(x, 200, "ok " + w.session);
        discord(w, "Наблюдение началось, часов: " + w.hours, "**Итог проверки**\n" + clean(q.get("text")), BLUE);
        if (!"1".equals(q.get("game"))) discord(w, "Minecraft на этом ПК не запущен", CLOSED, YELLOW);
    }

    static final String CLOSED = "Если игрок сейчас на сервере, он играет с другого ПК.";

    void apiBeat(HttpExchange x, Map<String, String> q) throws IOException {
        Watch w = alive(q);
        reply(x, w == null ? 403 : 200, w == null ? "нет такого наблюдения" : "ok");
    }

    void apiEvent(HttpExchange x, Map<String, String> q) throws IOException {
        Watch w = alive(q);
        if (w == null) { reply(x, 403, "нет такого наблюдения"); return; }
        reply(x, 200, "ok");
        String kind = q.getOrDefault("kind", ""), text = clean(q.get("text"));
        boolean end = kind.equals("stop") || kind.equals("finish");
        synchronized (this) {
            if (++w.events > MAX_EVENTS && !end) return;
            if (end) { byCode.remove(w.code); bySession.remove(w.session); save(); }
        }
        switch (kind) {
            case "found" -> discord(w, "Найден серьёзный признак", text + "\n\nЗаморозьте игрока и проверьте сейчас, пока это ещё в игре.", RED);
            case "doubt" -> discord(w, "Стоит проверить", text, YELLOW);
            case "game_closed" -> discord(w, "Minecraft на этом ПК закрыт", CLOSED, YELLOW);
            case "game_started" -> discord(w, "Minecraft снова запущен", "", GREY);
            case "error" -> discord(w, "Часть наблюдения не работает", text, YELLOW);
            case "stop" -> discord(w, "Игрок остановил наблюдение", text, YELLOW);
            case "finish" -> discord(w, "Наблюдение закончено", "Время вышло, программа закрылась сама.", GREEN);
            default -> { }
        }
    }

    Watch alive(Map<String, String> q) {
        boolean back;
        Watch w;
        synchronized (this) {
            w = bySession.get(q.getOrDefault("session", ""));
            if (w == null) return null;
            w.lastBeat = System.currentTimeMillis();
            back = w.silent;
            w.silent = false;
        }
        if (back) discord(w, "Сигнал вернулся", "", GREY);
        return w;
    }

    // ---- таймер: неиспользованные коды и пропавшие сигналы

    synchronized void check() {
        long now = System.currentTimeMillis();
        boolean changed = false;
        for (Iterator<Watch> i = byCode.values().iterator(); i.hasNext(); ) {
            Watch w = i.next();
            if (w.session.isEmpty()) {
                if (now - w.created < UNUSED) continue;
                discord(w, "Код не использован", "Игрок отказался от наблюдения или не запустил программу.", YELLOW);
            } else {
                if (now - w.lastBeat > SILENCE && !w.silent) {
                    w.silent = true;
                    discord(w, "Сигнал пропал", "Программу закрыли силой, выключили ПК или пропал интернет. Если игрок на сервере, проверьте его заново.", RED);
                }
                if (now < w.until + 10 * 60_000L) continue;
                bySession.remove(w.session);
            }
            i.remove();
            changed = true;
        }
        if (changed) save();
    }

    // ---- Discord

    void discord(Watch w, String title, String text, int color) {
        String json = "{\"allowed_mentions\":{\"parse\":[]},\"embeds\":[{\"title\":" + json(w.nick + ": " + title) + ",\"description\":" + json(text)
                + ",\"color\":" + color + ",\"footer\":{\"text\":" + json("LarpCheck, код " + w.code) + "}}]}";
        if (!outbox.offer(json)) System.err.println("Очередь Discord переполнена");
    }

    void sendLoop() {
        while (true) {
            try {
                String json = outbox.take();
                for (int i = 0; i < 6; i++) {
                    HttpRequest r = HttpRequest.newBuilder(URI.create(webhook)).timeout(Duration.ofSeconds(15))
                            .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(json)).build();
                    long wait = 5;
                    try {
                        HttpResponse<String> a = http.send(r, HttpResponse.BodyHandlers.ofString());
                        if (a.statusCode() / 100 == 2) break;
                        if (a.statusCode() == 429) wait = 1 + (long) Double.parseDouble(a.headers().firstValue("Retry-After").orElse("5"));
                        else if (a.statusCode() / 100 == 4) { System.err.println("Discord отказал: " + a.statusCode() + ". Проверьте webhook."); break; }
                    } catch (IOException e) {
                        System.err.println("Discord недоступен: " + e.getClass().getSimpleName());
                    }
                    TimeUnit.SECONDS.sleep(Math.min(wait, 60));
                }
            } catch (InterruptedException e) {
                return;
            } catch (RuntimeException e) {
                System.err.println("Ошибка отправки: " + e);
            }
        }
    }

    // ---- состояние переживает перезапуск

    void save() {
        Properties p = new Properties();
        int n = 0;
        for (Watch w : byCode.values())
            p.setProperty("w" + n++, String.join(",", w.code, w.nick, w.session, "" + w.hours, "" + w.created, "" + w.until));
        try (Writer out = Files.newBufferedWriter(state)) { p.store(out, null); }
        catch (IOException e) { System.err.println("Не удалось сохранить состояние: " + e.getMessage()); }
    }

    synchronized void load() throws IOException {
        if (!Files.exists(state)) return;
        Properties p = new Properties();
        try (var r = Files.newBufferedReader(state)) { p.load(r); }
        for (Object v : p.values()) {
            String[] a = v.toString().split(",", -1);
            if (a.length != 6) continue;
            Watch w = new Watch();
            w.code = a[0]; w.nick = a[1]; w.session = a[2];
            w.hours = Integer.parseInt(a[3]); w.created = Long.parseLong(a[4]); w.until = Long.parseLong(a[5]);
            w.lastBeat = System.currentTimeMillis();
            byCode.put(w.code, w);
            if (!w.session.isEmpty()) bySession.put(w.session, w);
        }
    }

    // ---- мелочи

    static String random(String abc, int n) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < n; i++) b.append(abc.charAt(RANDOM.nextInt(abc.length())));
        return b.toString();
    }

    // Текст приходит с ПК игрока: убираем разметку Discord и лишнюю длину.
    static String clean(String s) {
        if (s == null) return "";
        s = s.replaceAll("[\\p{Cntrl}&&[^\n]]", "").replaceAll("([\\\\*_~`|>\\[\\]()#@<])", "\\\\$1");
        return s.length() > 1500 ? s.substring(0, 1500) : s;
    }

    static String json(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c == '\n') b.append("\\n");
            else if (c < 32) b.append(' ');
            else b.append(c);
        }
        return b.append('"').toString();
    }

    static Map<String, String> parse(String body) {
        Map<String, String> m = new HashMap<>();
        for (String kv : body.split("&")) {
            int i = kv.indexOf('=');
            if (i > 0) m.put(URLDecoder.decode(kv.substring(0, i), StandardCharsets.UTF_8), URLDecoder.decode(kv.substring(i + 1), StandardCharsets.UTF_8));
        }
        return m;
    }

    static void reply(HttpExchange x, int status, String text) throws IOException { send(x, status, "text/plain", text); }
    static void page(HttpExchange x, int status, String html) throws IOException { send(x, status, "text/html", html); }

    static void send(HttpExchange x, int status, String type, String text) throws IOException {
        byte[] b = text.getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().set("Content-Type", type + "; charset=utf-8");
        x.getResponseHeaders().set("Cache-Control", "no-store");
        x.getResponseHeaders().set("X-Frame-Options", "DENY");
        x.sendResponseHeaders(status, b.length);
        x.getResponseBody().write(b);
    }

    static String form(String result) {
        return """
            <!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
            <title>LarpCheck: код</title><style>
            :root{color-scheme:dark}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#111315;color:#eceef0;font:15px/1.5 "Segoe UI",system-ui,sans-serif}
            main{width:min(340px,calc(100vw - 40px));padding:32px 0}h1{font-size:26px;font-weight:600;margin:0 0 22px}
            label{display:block;color:#969da5;font-size:13px;margin:14px 0 6px}
            input,select{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #2a2f34;border-radius:8px;background:#1a1d20;color:inherit;font:inherit}
            button{margin-top:22px;padding:11px 22px;border:0;border-radius:8px;background:#eceef0;color:#111315;font:inherit;font-weight:600;cursor:pointer}
            .code{font:600 30px Consolas,monospace;margin:0 0 4px;user-select:all}.muted{color:#969da5;margin:0 0 22px}.bad{color:#ff7b72;margin:0 0 8px}
            </style></head><body><main><h1>Код для проверки</h1>""" + result + """
            <form method="post" action="/" autocomplete="on"><label for="n">Ник игрока</label><input id="n" name="nick" required maxlength="16" autocomplete="off">
            <label for="h">Сколько наблюдать</label><select id="h" name="hours"><option value="1">1 час</option><option value="2" selected>2 часа</option><option value="3">3 часа</option></select>
            <label for="p">Пароль модераторов</label><input id="p" name="password" type="password" required autocomplete="current-password">
            <button>Получить код</button></form></main></body></html>""";
    }
}
