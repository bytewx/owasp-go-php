// Package verify проверяет 15 требований спецификации на работающем комплексе.
// Те же проверки доступны на странице «Требования» и в go test.
package verify

import (
	"encoding/json"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"time"

	"codeguard/internal/bench"
	"codeguard/internal/demo"
	"codeguard/internal/deps"
	"codeguard/internal/gate"
	"codeguard/internal/rules"
	"codeguard/internal/scan"
)

type Check struct {
	ID, Text, Criterion, Method string
	OK                          bool
	Result                      string
}

// AccessMatrix задаёт пакет web: проверка ролей настоящими HTTP-запросами.
var AccessMatrix func() (ok, total int, err error)

func All() []Check {
	b := bench.Run()
	cs := []Check{fr01(), fr02(), fr03(), fr04(), fr05(), nfr01(b), nfr02(b), nfr03(), nfr04(), nfr05(), nfr06(), nfr07(), br01(), br02(), br03()}
	return cs
}

func result(findings int, sev string) scan.Result {
	r := scan.Result{}
	for i := 0; i < findings; i++ {
		r.Findings = append(r.Findings, scan.Finding{ID: fmt.Sprint(sev, i), Severity: sev})
	}
	return r
}

func fr01() Check {
	c := Check{ID: "FR-01", Text: "Проверка запускается для каждого запроса на слияние, где изменены файлы Go или PHP", Criterion: "10 запросов (5 на Go, 5 на PHP) — 10 запусков", Method: "Интеграционное тестирование"}
	run, extra := 0, 0
	for i := 0; i < 5; i++ {
		for _, f := range []string{fmt.Sprintf("svc%d/main.go", i), fmt.Sprintf("site%d/index.php", i)} {
			if scan.NeedsScan([]string{"README.md", f}) && scan.Run(scan.Files{f: source(f)}, scan.Options{Offline: true}).GoFiles+scan.Run(scan.Files{f: source(f)}, scan.Options{Offline: true}).PHPFiles == 1 {
				run++
			}
		}
	}
	for _, f := range []string{"README.md", "docs/a.png", "style.css"} {
		if scan.NeedsScan([]string{f}) {
			extra++
		}
	}
	c.OK = run == 10 && extra == 0
	c.Result = fmt.Sprintf("запусков %d из 10, лишних %d", run, extra)
	return c
}

func source(name string) []byte {
	if strings.HasSuffix(name, ".go") {
		return []byte("package main\n\nfunc main() {}\n")
	}
	return []byte("<?php\necho 'ok';\n")
}

func fr02() Check {
	c := Check{ID: "FR-02", Text: "У каждой уязвимости в отчёте есть файл, строка, CWE и категория OWASP Top 10:2025", Criterion: "4 поля заполнены у 100% записей", Method: "Модульное тестирование"}
	n, full := 0, 0
	for _, p := range demo.Projects {
		fs, _ := demo.Files(p.ID)
		for _, f := range scan.Run(fs, scan.Options{Offline: true}).Findings {
			n++
			if f.File != "" && f.Line > 0 && strings.HasPrefix(f.CWE, "CWE-") && strings.Contains(f.OWASP, ":2025 ") {
				full++
			}
		}
	}
	c.OK = n > 0 && n == full
	c.Result = fmt.Sprintf("заполнено %d из %d записей", full, n)
	return c
}

var vulnerableGo = map[string]string{"golang.org/x/text": "v0.3.5", "github.com/dgrijalva/jwt-go": "v3.2.0+incompatible", "gopkg.in/yaml.v2": "v2.2.2", "github.com/gin-gonic/gin": "v1.6.0", "golang.org/x/crypto": "v0.16.0"}
var vulnerablePHP = map[string]string{"guzzlehttp/guzzle": "6.2.0", "twig/twig": "v2.4.0", "phpmailer/phpmailer": "v5.2.0", "symfony/http-foundation": "v4.4.0", "laravel/framework": "v5.5.0"}

func fr03() Check {
	c := Check{ID: "FR-03", Text: "Выявляются зависимости с известными уязвимостями в go.mod и composer.lock", Criterion: "10 из 10 заранее добавленных", Method: "Интеграционное тестирование"}
	mod := "module x\n\nrequire (\n"
	for p, v := range vulnerableGo {
		mod += "\t" + p + " " + v + "\n"
	}
	type pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var ps []pkg
	for p, v := range vulnerablePHP {
		ps = append(ps, pkg{p, v})
	}
	lock, _ := json.Marshal(map[string]any{"packages": ps})
	r := scan.Run(scan.Files{"go.mod": []byte(mod + ")\n"), "composer.lock": lock}, scan.Options{Offline: true})
	found := map[string]bool{}
	for _, f := range r.Findings {
		found[strings.Fields(f.Message)[0]] = true
	}
	c.OK = len(found) == 10 && len(r.Errors) == 0
	c.Result = fmt.Sprintf("найдено %d из 10", len(found))
	return c
}

func fr04() Check {
	c := Check{ID: "FR-04", Text: "При нарушении BR-01 выдаётся статус «не пройдено»", Criterion: "1 уязвимость High — «не пройдено», 0 — «пройдено»", Method: "Граничные значения"}
	a := gate.Evaluate("p", result(1, rules.High), nil, time.Now())
	b := gate.Evaluate("p", result(0, rules.High), nil, time.Now())
	c.OK = !a.Passed && b.Passed
	c.Result = fmt.Sprintf("1 → «%s», 0 → «%s»", a.Status(), b.Status())
	return c
}

func wrap(lang, code string) scan.Files {
	if lang == "PHP" {
		return scan.Files{"a.php": []byte("<?php\n" + code + "\n")}
	}
	im := ""
	for _, p := range []string{"crypto/md5", "encoding/gob", "encoding/hex", "encoding/json", "fmt", "html", "net", "net/http", "net/url", "os", "os/exec", "path/filepath", "golang.org/x/crypto/bcrypt"} {
		im += "\t\"" + p + "\"\n"
	}
	return scan.Files{"a.go": []byte("package main\n\nimport (\n" + im + ")\n\nfunc handler(w http.ResponseWriter, r *http.Request, db *sql.DB, password string) {\n" + code + "\n}\n")}
}

func fr05() Check {
	c := Check{ID: "FR-05", Text: "Для уязвимости есть пример исправления на языке проверяемого файла", Criterion: "18 примеров: 9 классов × 2 языка", Method: "Классы эквивалентности"}
	have, proven := 0, 0
	for _, r := range rules.All {
		for _, l := range []string{"Go", "PHP"} {
			e := r.Example(l)
			if e.Bad != "" && e.Good != "" {
				have++
			}
			if r.ID == "deps" {
				continue
			}
			hit := func(code string) bool {
				for _, f := range scan.Run(wrap(l, code), scan.Options{Offline: true}).Findings {
					if f.Rule == r.ID {
						return true
					}
				}
				return false
			}
			if hit(e.Bad) && !hit(e.Good) {
				proven++
			}
		}
	}
	c.OK = have == 18 && proven == 16
	c.Result = fmt.Sprintf("примеров %d; анализатор подтвердил разницу «было — стало» в %d из 16 примеров кода", have, proven)
	return c
}

func nfr01(b bench.Report) Check {
	return Check{ID: "NFR-01", Text: "Обнаруживается не менее 80% уязвимостей контрольного набора", Criterion: "не менее 80 из 100", Method: "Системное тестирование на размеченном наборе",
		OK: b.Total.Recall() >= bench.MinRecall, Result: fmt.Sprintf("найдено %d из %d (%.0f%%)", b.Total.Found, b.Total.Bad, b.Total.Recall())}
}

func nfr02(b bench.Report) Check {
	return Check{ID: "NFR-02", Text: "Доля ложных срабатываний не превышает 20%", Criterion: "ложных не более 20% всех срабатываний", Method: "Системное тестирование на размеченном наборе",
		OK: b.Total.FalseShare() <= bench.MaxFalse, Result: fmt.Sprintf("ложных %d из %d срабатываний (%.1f%%)", b.Total.Falses, b.Total.Falses+b.Total.Found, b.Total.FalseShare())}
}

// Big собирает проект заданного размера из учебных файлов.
func Big(lines int) scan.Files {
	out, n := scan.Files{}, 0
	for i := 0; n < lines; i++ {
		for _, id := range []string{"shop-go", "shop-go-fixed", "shop-php", "shop-php-fixed"} {
			fs, _ := demo.Files(id)
			for name, b := range fs {
				if strings.HasSuffix(name, ".go") || strings.HasSuffix(name, ".php") {
					out[fmt.Sprintf("m%d/%s/%s", i, id, name)] = b
					n += strings.Count(string(b), "\n") + 1
				}
			}
		}
	}
	return out
}

func nfr03() Check {
	c := Check{ID: "NFR-03", Text: "95% проверок проекта до 100 000 строк завершаются не более чем за 10 минут", Criterion: "P95 ≤ 10 мин на 20 запусках", Method: "Нагрузочное тестирование"}
	fs := Big(100_000)
	var ds []time.Duration
	lines := 0
	for i := 0; i < 20; i++ {
		r := scan.Run(fs, scan.Options{Offline: true})
		ds = append(ds, r.Duration)
		lines = r.Lines
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	c.OK = ds[18] <= 10*time.Minute
	c.Result = fmt.Sprintf("P95 = %.1f с, %d строк, 20 запусков, ядер процессора: %d", ds[18].Seconds(), lines, runtime.NumCPU())
	return c
}

func nfr04() Check {
	c := Check{ID: "NFR-04", Text: "При ошибке или превышении времени любого анализатора — «не пройдено»", Criterion: "сбой каждого анализатора всегда даёт «не пройдено»", Method: "Негативное тестирование"}
	fs, _ := demo.Files("shop-go-fixed")
	ok, n := 0, 0
	for _, a := range scan.Analyzers {
		for _, kind := range []string{"crash", "hang"} {
			n++
			r := scan.Run(fs, scan.Options{Offline: true, Timeout: 300 * time.Millisecond, Fault: map[string]string{a: kind}})
			if !gate.Evaluate("p", r, nil, time.Now()).Passed && len(r.Errors) > 0 {
				ok++
			}
		}
	}
	base := gate.Evaluate("p", scan.Run(fs, scan.Options{Offline: true}), nil, time.Now()).Passed
	br, _ := demo.Files("broken-php")
	n++
	if !gate.Evaluate("p", scan.Run(br, scan.Options{Offline: true}), nil, time.Now()).Passed {
		ok++
	}
	c.OK = ok == n && base
	c.Result = fmt.Sprintf("«не пройдено» в %d из %d сбоев (%d анализатора: остановка и зависание, плюс неразобранный файл)", ok, n, len(scan.Analyzers))
	return c
}

func nfr05() Check {
	c := Check{ID: "NFR-05", Text: "Операции, не разрешённые роли, отклоняются", Criterion: "все сочетания «роль × операция» совпадают с матрицей, запрещённые — 403", Method: "Чёрный ящик, негативное тестирование"}
	if AccessMatrix == nil {
		c.Result = "проверка недоступна"
		return c
	}
	ok, n, err := AccessMatrix()
	c.OK = err == nil && ok == n && n > 0
	c.Result = fmt.Sprintf("совпало %d из %d сочетаний", ok, n)
	if err != nil {
		c.Result += ": " + err.Error()
	}
	return c
}

func nfr06() Check {
	c := Check{ID: "NFR-06", Text: "Полные значения секретов не попадают в отчёт", Criterion: "0 полных совпадений для 10 секретов", Method: "Интеграционное тестирование"}
	var secrets []string
	g, p := "package main\n\n", "<?php\n"
	for i := 0; i < 5; i++ {
		a, b := fmt.Sprintf("Go%dq-Secret-%d7", i, i), fmt.Sprintf("Ph%dz-Secret-%d3", i, i)
		secrets = append(secrets, a, b)
		g += fmt.Sprintf("const apiKey%d = %q\n", i, a)
		p += fmt.Sprintf("$apiKey%d = '%s';\n", i, b)
	}
	r := scan.Run(scan.Files{"a.go": []byte(g), "a.php": []byte(p)}, scan.Options{Offline: true})
	out, _ := json.Marshal(r)
	leaks := 0
	for _, s := range secrets {
		leaks += strings.Count(string(out), s)
	}
	c.OK = len(r.Findings) == 10 && leaks == 0
	c.Result = fmt.Sprintf("секретов найдено %d из 10, полных значений в отчёте %d", len(r.Findings), leaks)
	return c
}

func nfr07() Check {
	c := Check{ID: "NFR-07", Text: "Данные об уязвимостях получены не ранее чем за 24 ч до проверки", Criterion: "разница не более 24 ч", Method: "Интеграционное тестирование"}
	if err := deps.Fresh(time.Now()); err != nil {
		c.Result = err.Error()
		return c
	}
	t, g, p := deps.Info()
	h := time.Since(t)
	c.OK = h <= deps.MaxAge
	c.Result = fmt.Sprintf("возраст базы %.1f ч, записей: Go %d, PHP %d", h.Hours(), g, p)
	return c
}

func approved(now time.Time) gate.Exception {
	return gate.Exception{Project: "p", Finding: "High0", Author: "dev", Requester: "dev", Status: gate.Approved, DecidedBy: "sec", DecidedAt: now}
}

func br01() Check {
	c := Check{ID: "BR-01", Text: "Слияние запрещено при уязвимости High или Critical без действующего исключения", Criterion: "High — запрет, High с исключением — разрешение, Medium — разрешение", Method: "Белый ящик, все ветви"}
	now := time.Now()
	a := gate.Evaluate("p", result(1, rules.High), nil, now).Passed
	b := gate.Evaluate("p", result(1, rules.High), []gate.Exception{approved(now)}, now).Passed
	m := gate.Evaluate("p", result(1, rules.Medium), nil, now).Passed
	k := gate.Evaluate("p", result(1, rules.Critical), nil, now).Passed
	c.OK = !a && b && m && !k
	c.Result = fmt.Sprintf("High: %s; Critical: %s; High с исключением: %s; Medium: %s", yes(a), yes(k), yes(b), yes(m))
	return c
}

func yes(b bool) string {
	if b {
		return "разрешено"
	}
	return "запрещено"
}

func br02() Check {
	c := Check{ID: "BR-02", Text: "Исключение действует 30 календарных дней", Criterion: "30-й день — разрешено, 31-й — запрещено", Method: "Переходы состояний, граничные значения"}
	now := time.Now()
	e := []gate.Exception{approved(now)}
	r := result(1, rules.High)
	a := gate.Evaluate("p", r, e, now.AddDate(0, 0, 29)).Passed
	b := gate.Evaluate("p", r, e, now.AddDate(0, 0, 30)).Passed
	c.OK = a && !b
	c.Result = fmt.Sprintf("30-й день: %s, 31-й день: %s", yes(a), yes(b))
	return c
}

func br03() Check {
	c := Check{ID: "BR-03", Text: "Исключение утверждает специалист по ИБ, который не является автором изменения", Criterion: "попытка автора отклоняется", Method: "Переходы состояний, негативное тестирование"}
	own := gate.Exception{Author: "sec", Requester: "dev", Status: gate.Requested}
	other := gate.Exception{Author: "dev", Requester: "dev", Status: gate.Requested}
	a, b := own.Decide("sec", true, time.Now()), other.Decide("sec", true, time.Now())
	again := other.Decide("sec2", false, time.Now())
	c.OK = a == gate.ErrOwn && b == nil && again == gate.ErrDecided
	c.Result = "автор: отклонено; другой специалист: утверждено; повторное решение: отклонено"
	if !c.OK {
		c.Result = fmt.Sprint(a, b, again)
	}
	return c
}
