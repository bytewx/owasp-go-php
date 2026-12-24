// Package rules — каталог классов уязвимостей: связь CWE, OWASP Top 10:2025
// и ASVS 5.0.0, уровень опасности и пример исправления для каждого языка.
package rules

type Example struct{ Bad, Good, Why string }

type Rule struct {
	ID       string
	Title    string
	CWE      string
	OWASP    string
	ASVS     string
	Severity string
	Advice   string
	Go, PHP  Example
}

const (
	Critical = "Critical"
	High     = "High"
	Medium   = "Medium"
)

var All = []Rule{
	{ID: "sqli", Title: "SQL-инъекция", CWE: "CWE-89", OWASP: "A05:2025 Injection", ASVS: "v5.0.0-1.2.4", Severity: Critical,
		Advice: "Передавайте значения отдельно от текста запроса — через параметры.",
		Go: Example{Bad: `id := r.URL.Query().Get("id")
rows, err := db.Query("SELECT name FROM users WHERE id = " + id)`, Good: `id := r.URL.Query().Get("id")
rows, err := db.Query("SELECT name FROM users WHERE id = ?", id)`, Why: "Драйвер отправляет значение отдельно, поэтому оно не может изменить запрос."},
		PHP: Example{Bad: `$id = $_GET['id'];
$res = $pdo->query("SELECT name FROM users WHERE id = $id");`, Good: `$st = $pdo->prepare('SELECT name FROM users WHERE id = ?');
$st->execute([$_GET['id']]);`, Why: "Подготовленный запрос не смешивает данные с командой SQL."}},
	{ID: "cmd", Title: "Внедрение команд ОС", CWE: "CWE-78", OWASP: "A05:2025 Injection", ASVS: "v5.0.0-1.2.5", Severity: Critical,
		Advice: "Не запускайте командную оболочку. Имя программы задайте в коде, а данные передайте аргументом.",
		Go: Example{Bad: `host := r.FormValue("host")
out, err := exec.Command("sh", "-c", "ping -c 1 "+host).Output()`, Good: `host := r.FormValue("host")
if net.ParseIP(host) == nil {
	http.Error(w, "нужен IP-адрес", http.StatusBadRequest)
	return
}
out, err := exec.Command("ping", "-c", "1", host).Output()`, Why: "Без оболочки символы ; и | не имеют особого смысла."},
		PHP: Example{Bad: `$host = $_POST['host'];
echo shell_exec("ping -c 1 " . $host);`, Good: `$host = $_POST['host'];
if (!filter_var($host, FILTER_VALIDATE_IP)) {
    exit('нужен IP-адрес');
}
$out = shell_exec('ping -c 1 ' . escapeshellarg($host));`, Why: "Проверка формата и escapeshellarg не дают выйти за пределы аргумента."}},
	{ID: "xss", Title: "Межсайтовый скриптинг (XSS)", CWE: "CWE-79", OWASP: "A05:2025 Injection", ASVS: "v5.0.0-1.2.1", Severity: High,
		Advice: "Экранируйте данные перед выводом с учётом места на странице.",
		Go: Example{Bad: `name := r.FormValue("name")
fmt.Fprintf(w, "<h1>Привет, %s</h1>", name)`, Good: `name := r.FormValue("name")
fmt.Fprintf(w, "<h1>Привет, %s</h1>", html.EscapeString(name))`, Why: "Лучше всего — html/template: он экранирует данные сам."},
		PHP: Example{Bad: `echo "<h1>Привет, " . $_GET['name'] . "</h1>";`, Good: `echo "<h1>Привет, " . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') . "</h1>";`, Why: "Символы < > \" ' превращаются в безопасный текст."}},
	{ID: "path", Title: "Обход каталога", CWE: "CWE-22", OWASP: "A01:2025 Broken Access Control", ASVS: "v5.0.0-5.3.2", Severity: High,
		Advice: "Не используйте имя от пользователя как путь. Берите имя без каталогов или выбирайте файл из списка.",
		Go: Example{Bad: `name := r.URL.Query().Get("file")
data, err := os.ReadFile("/srv/files/" + name)`, Good: `name := filepath.Base(r.URL.Query().Get("file"))
data, err := os.ReadFile(filepath.Join("/srv/files", name))`, Why: "filepath.Base отбрасывает ../ и каталоги."},
		PHP: Example{Bad: `include 'pages/' . $_GET['page'] . '.php';`, Good: `$pages = ['home', 'about'];
$page = $_GET['page'] ?? 'home';
if (!in_array($page, $pages, true)) {
    $page = 'home';
}
include 'pages/' . $page . '.php';`, Why: "Подключить можно только файл из заранее известного списка."}},
	{ID: "ssrf", Title: "Подделка запросов сервера (SSRF)", CWE: "CWE-918", OWASP: "A01:2025 Broken Access Control", ASVS: "v5.0.0-1.3.6", Severity: High,
		Advice: "Разрешайте запросы только к узлам из белого списка.",
		Go: Example{Bad: `resp, err := http.Get(r.FormValue("url"))`, Good: `allowed := map[string]bool{"api.example.com": true}
u, err := url.Parse(r.FormValue("url"))
if err != nil || u.Scheme != "https" || !allowed[u.Hostname()] {
	http.Error(w, "адрес не разрешён", http.StatusBadRequest)
	return
}
resp, err := http.Get(u.String())`, Why: "Сервер не обратится к внутренним адресам по чужой просьбе."},
		PHP: Example{Bad: `$ch = curl_init($_GET['url']);
curl_exec($ch);`, Good: `$url = $_GET['url'];
$host = parse_url($url, PHP_URL_HOST);
if (!in_array($host, ['api.example.com'], true)) {
    exit('адрес не разрешён');
}
$ch = curl_init($url);
curl_exec($ch);`, Why: "Проверяется узел, а не весь текст адреса."}},
	{ID: "deser", Title: "Небезопасная десериализация", CWE: "CWE-502", OWASP: "A08:2025 Software or Data Integrity Failures", ASVS: "v5.0.0-1.5.2", Severity: High,
		Advice: "Для обмена данными используйте JSON и заранее описанную структуру.",
		Go: Example{Bad: `var p Profile
err := gob.NewDecoder(r.Body).Decode(&p)`, Good: `var p Profile
err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&p)`, Why: "gob не рассчитан на недоверенные данные; у JSON ограничены типы, а здесь ещё и размер."},
		PHP: Example{Bad: `$cart = unserialize($_COOKIE['cart']);`, Good: `$cart = json_decode($_COOKIE['cart'], true);`, Why: "json_decode не создаёт объекты и не вызывает их методы."}},
	{ID: "hash", Title: "Слабое хеширование паролей", CWE: "CWE-916", OWASP: "A04:2025 Cryptographic Failures", ASVS: "v5.0.0-11.4.2", Severity: High,
		Advice: "Храните пароли с помощью медленной функции: Argon2id, bcrypt или PBKDF2.",
		Go: Example{Bad: `sum := md5.Sum([]byte(password))
save(login, hex.EncodeToString(sum[:]))`, Good: `h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
save(login, string(h))`, Why: "Быстрый хеш подбирается перебором, медленный — нет."},
		PHP: Example{Bad: `$hash = md5($password);`, Good: `$hash = password_hash($password, PASSWORD_DEFAULT);`, Why: "password_hash сама добавляет соль и выбирает стойкий алгоритм."}},
	{ID: "secret", Title: "Секрет в коде", CWE: "CWE-798", OWASP: "A07:2025 Authentication Failures", ASVS: "v5.0.0-13.3.1", Severity: High,
		Advice: "Храните секреты вне кода: в переменных окружения или хранилище секретов. Найденный секрет замените.",
		Go:     Example{Bad: `const dbPassword = "Qw3rty-prod-2026"`, Good: `dbPassword := os.Getenv("DB_PASSWORD")`, Why: "Код видят многие, и секрет останется в истории Git."},
		PHP:    Example{Bad: `$dbPassword = 'Qw3rty-prod-2026';`, Good: `$dbPassword = getenv('DB_PASSWORD');`, Why: "Код видят многие, и секрет останется в истории Git."}},
	{ID: "deps", Title: "Уязвимая зависимость", CWE: "CWE-1395", OWASP: "A03:2025 Software Supply Chain Failures", ASVS: "v5.0.0-15.2.1", Severity: High,
		Advice: "Обновите библиотеку до версии, в которой уязвимость исправлена.",
		Go: Example{Bad: `require golang.org/x/text v0.3.5`, Good: `go get golang.org/x/text@latest
go mod tidy`, Why: "Команда обновит версию в go.mod."},
		PHP: Example{Bad: `"name": "guzzlehttp/guzzle", "version": "6.2.0"`, Good: `composer update guzzlehttp/guzzle`, Why: "Команда обновит версию в composer.lock."}},
}

// WeakHash — та же область, но хеш используется не для пароля.
var WeakHash = Rule{ID: "weakhash", Title: "Устаревшая хеш-функция", CWE: "CWE-328", OWASP: "A04:2025 Cryptographic Failures", ASVS: "v5.0.0-11.4.1", Severity: Medium,
	Advice: "Замените MD5 и SHA-1 на SHA-256.",
	Go:     Example{Bad: `sum := md5.Sum(data)`, Good: `sum := sha256.Sum256(data)`, Why: "Для MD5 и SHA-1 известны коллизии."},
	PHP:    Example{Bad: `$sum = md5($data);`, Good: `$sum = hash('sha256', $data);`, Why: "Для MD5 и SHA-1 известны коллизии."}}

func Get(id string) Rule {
	for _, r := range All {
		if r.ID == id {
			return r
		}
	}
	return WeakHash
}

func (r Rule) Example(lang string) Example {
	if lang == "PHP" {
		return r.PHP
	}
	return r.Go
}
