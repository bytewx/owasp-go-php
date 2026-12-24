// Package scan запускает анализаторы и сводит результаты к единому виду.
package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"codeguard/internal/deps"
	"codeguard/internal/golang"
	"codeguard/internal/ir"
	"codeguard/internal/php"
	"codeguard/internal/rules"
	"codeguard/internal/taint"
)

type Finding struct {
	Rule     string       `json:"rule"`
	Title    string       `json:"title"`
	CWE      string       `json:"cwe"`
	OWASP    string       `json:"owasp"`
	ASVS     string       `json:"asvs"`
	Severity string       `json:"severity"`
	Lang     string       `json:"lang"`
	File     string       `json:"file"`
	Line     int          `json:"line"`
	Code     string       `json:"code"`
	Message  string       `json:"message"`
	Trace    []taint.Step `json:"trace,omitempty"`
	FixCmd   string       `json:"fix,omitempty"`
	ID       string       `json:"id"` // отпечаток: не меняется при сдвиге строк
}

type Result struct {
	Findings []Finding     `json:"findings"`
	Errors   []string      `json:"errors,omitempty"` // сбой анализатора: результат неполный
	GoFiles  int           `json:"goFiles"`
	PHPFiles int           `json:"phpFiles"`
	Lines    int           `json:"lines"`
	Duration time.Duration `json:"duration"`
}

type Options struct {
	Disabled map[string]bool // отключённые правила
	Timeout  time.Duration
	Offline  bool              // не обновлять базу уязвимостей (для контрольного набора)
	Fault    map[string]string // проверка отказоустойчивости: анализатор -> "crash" или "hang"
}

// Analyzers — независимые анализаторы комплекса.
var Analyzers = []string{"Go", "PHP", "зависимостей"}

// NeedsScan: проверка нужна, если изменены файлы Go, PHP или зависимости (FR-01).
func NeedsScan(changed []string) bool {
	for _, f := range changed {
		if Wanted(f) {
			return true
		}
	}
	return false
}

type Files map[string][]byte

var skipDir = map[string]bool{"vendor": true, "node_modules": true, ".git": true, "testdata": true, "third_party": true}

func wanted(p string) bool {
	b := filepath.Base(p)
	return strings.HasSuffix(b, ".go") || strings.HasSuffix(b, ".php") || b == "go.mod" || b == "composer.lock"
}

const maxFile = 2 << 20

// Wanted сообщает, нужно ли проверять файл с таким путём.
func Wanted(p string) bool {
	for _, d := range strings.Split(filepath.ToSlash(filepath.Dir(p)), "/") {
		if skipDir[d] {
			return false
		}
	}
	return wanted(p)
}

// Load читает исходники из каталога. Чтение идёт через os.Root, поэтому
// символическая ссылка не выведет за пределы проекта.
func Load(dir string) (Files, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	out := Files{}
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDir[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !wanted(p) {
			return nil
		}
		b, err := fs.ReadFile(root.FS(), p)
		if err != nil {
			return err
		}
		out[p] = b
		return nil
	})
	return out, err
}

func Run(files Files, o Options) Result {
	start := time.Now()
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	type part struct {
		f    []Finding
		errs []string
	}
	var res Result
	names := make([]string, 0, len(files))
	for n, b := range files {
		names = append(names, n)
		if strings.HasSuffix(n, ".go") {
			res.GoFiles++
		} else if strings.HasSuffix(n, ".php") {
			res.PHPFiles++
		} else {
			continue
		}
		res.Lines += strings.Count(string(b), "\n") + 1
	}
	sort.Strings(names)
	jobs := map[string]func() ([]Finding, []string){
		"Go":           func() ([]Finding, []string) { return code(ctx, names, files, ".go", "Go", golang.Parse) },
		"PHP":          func() ([]Finding, []string) { return code(ctx, names, files, ".php", "PHP", php.Parse) },
		"зависимостей": func() ([]Finding, []string) { return dependencies(names, files, o.Offline) },
	}
	parts := map[string]chan part{}
	for _, name := range Analyzers {
		job := jobs[name]
		ch := make(chan part, 1)
		parts[name] = ch
		go func() {
			defer func() {
				if r := recover(); r != nil {
					ch <- part{errs: []string{fmt.Sprintf("Анализатор %s завершился с ошибкой: %v", name, r)}}
				}
			}()
			switch o.Fault[name] {
			case "crash":
				panic("принудительная остановка")
			case "hang":
				<-ctx.Done()
				time.Sleep(50 * time.Millisecond)
			}
			f, e := job()
			ch <- part{f, e}
		}()
	}
	for _, name := range Analyzers {
		select {
		case p := <-parts[name]:
			res.Findings = append(res.Findings, p.f...)
			res.Errors = append(res.Errors, p.errs...)
		case <-ctx.Done():
			res.Errors = append(res.Errors, fmt.Sprintf("Анализатор %s не уложился в отведённое время", name))
		}
	}
	kept := res.Findings[:0]
	for _, f := range res.Findings {
		if !o.Disabled[f.Rule] {
			kept = append(kept, f)
		}
	}
	res.Findings = kept
	order := map[string]int{rules.Critical: 0, rules.High: 1, rules.Medium: 2}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if order[a.Severity] != order[b.Severity] {
			return order[a.Severity] < order[b.Severity]
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	seen := map[string]int{}
	for i := range res.Findings {
		f := &res.Findings[i]
		h := sha256.Sum256([]byte(f.Rule + "|" + f.File + "|" + strings.Join(strings.Fields(f.Code), "") + f.Message))
		id := hex.EncodeToString(h[:6])
		seen[id]++
		f.ID = fmt.Sprintf("%s-%d", id, seen[id])
	}
	sort.Strings(res.Errors)
	res.Duration = time.Since(start)
	return res
}

var classRule = map[taint.Bits]string{taint.SQL: "sqli", taint.CMD: "cmd", taint.XSS: "xss", taint.PATH: "path", taint.SSRF: "ssrf", taint.DESER: "deser", taint.HASH: "hash"}

func make1(r rules.Rule, lang, file string, line int, code, msg string) Finding {
	return Finding{Rule: r.ID, Title: r.Title, CWE: r.CWE, OWASP: r.OWASP, ASVS: r.ASVS, Severity: r.Severity, Lang: lang, File: file, Line: line, Code: code, Message: msg}
}

func code(ctx context.Context, names []string, files Files, ext, lang string, parse func(string, []byte) (*ir.File, error)) (out []Finding, errs []string) {
	var irs []*ir.File
	src := map[string][]string{}
	for _, n := range names {
		if !strings.HasSuffix(n, ext) {
			continue
		}
		if len(files[n]) > maxFile {
			errs = append(errs, fmt.Sprintf("%s: файл больше 2 МБ, не проверен", n))
			continue
		}
		f, err := parse(n, files[n])
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: код не разобран (%v)", n, err))
			continue
		}
		irs = append(irs, f)
		src[n] = strings.Split(string(files[n]), "\n")
	}
	secrets, seen := map[string]bool{}, map[string]bool{}
	for _, f := range irs {
		if strings.HasSuffix(f.Path, "_test.go") || strings.HasSuffix(f.Path, "Test.php") {
			continue // в тестах пароли учебные
		}
		for _, l := range f.Literals {
			k := fmt.Sprint(f.Path, l.Line)
			if !IsSecret(l.Name, l.Value) || seen[k] {
				continue
			}
			seen[k], secrets[l.Value] = true, true
			msg := "Значение «" + l.Name + "» записано прямо в коде"
			if l.Name == "" {
				msg = "Пароль или ключ записан внутри строки"
			}
			out = append(out, make1(rules.Get("secret"), lang, f.Path, l.Line, lineAt(src[f.Path], l.Line), msg))
		}
	}
	for _, h := range taint.Run(irs, func() bool { return ctx.Err() != nil }) {
		r := rules.Get(classRule[h.Class])
		if h.Weak {
			r = rules.WeakHash
		}
		msg := h.Source + " → " + h.Sink
		if h.Class == taint.HASH {
			msg = "Быстрая хеш-функция " + h.Sink
			if !h.Weak {
				msg += " применяется к паролю"
			}
			h.Path = nil
		}
		f := make1(r, lang, h.File, h.Line, lineAt(src[h.File], h.Line), msg)
		if h.Local { // командную строку задаёт сам владелец системы
			f.Severity = rules.Medium
		}
		f.Trace = h.Path
		out = append(out, f)
	}
	for i := range out {
		out[i].Code = Mask(out[i].Code, secrets)
		for j := range out[i].Trace {
			out[i].Trace[j].Text = Mask(out[i].Trace[j].Text, secrets)
		}
	}
	return out, errs
}

func lineAt(l []string, n int) string {
	if n < 1 || n > len(l) {
		return ""
	}
	s := strings.TrimSpace(l[n-1])
	if r := []rune(s); len(r) > 240 {
		s = string(r[:240]) + "…"
	}
	return s
}

var (
	secretName  = regexp.MustCompile(`(?i)(passw|passwd|pwd|secret|api_?key|apikey|token|private_?key|access_?key|credential|encryption_?key|jwt_?key|signing_?key)`)
	notSecret   = regexp.MustCompile(`(?i)(field|label|header|param|column|name|url|uri|path|regex|pattern|placeholder|message|error|title|type|prefix|hint|table|query|format|endpoint)s?$`)
	knownSecret = regexp.MustCompile(`(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{20}|sk_live_[A-Za-z0-9]{16,}|xox[bap]-[A-Za-z0-9-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|AIza[0-9A-Za-z_-]{35})`)
	dsn         = regexp.MustCompile(`(?:://|^)[\w.-]+:([^@:/\s$%{<]{4,})@(?:tcp\(|[\w.-]+)`)
	letters     = regexp.MustCompile(`^[A-Za-z]{1,40}$`)
	plainWord   = regexp.MustCompile(`^[a-z]+([_\-. ][a-z]+)*$`)
	template    = regexp.MustCompile(`(\$\{|\{\{|%s|%v|<[a-z_-]+>|\*{3}|^\$)`)
	placeholder = regexp.MustCompile(`(?i)(example|changeme|change_me|your[_-]?|xxx|todo|dummy|placeholder|<|>)`)
)

// IsSecret решает, похож ли литерал на настоящий секрет.
func IsSecret(name, v string) bool {
	if knownSecret.MatchString(v) {
		return true
	}
	if m := dsn.FindStringSubmatch(v); m != nil && !placeholder.MatchString(m[1]) {
		return true
	}
	if !secretName.MatchString(name) || notSecret.MatchString(name) || len(v) < 6 || len(v) > 400 {
		return false
	}
	for _, r := range v {
		if r > 126 { // обычный текст, а не ключ
			return false
		}
	}
	if placeholder.MatchString(v) || template.MatchString(v) || strings.ContainsAny(v, " \n\t") || strings.HasPrefix(v, "/") || strings.Contains(v, "://") {
		return false
	}
	if letters.MatchString(v) && strings.HasSuffix(strings.ToLower(name), "key") {
		return false // имя ключа в хранилище, а не сам ключ
	}
	if plainWord.MatchString(v) { // «password», «access_token» — это имена полей
		return false
	}
	return true
}

// Mask скрывает секреты в тексте отчёта (NFR-06).
func Mask(s string, secrets map[string]bool) string {
	for v := range secrets {
		s = strings.ReplaceAll(s, v, "•••")
	}
	s = knownSecret.ReplaceAllString(s, "•••")
	return s
}

func dependencies(names []string, files Files, offline bool) (out []Finding, errs []string) {
	fresh := offline
	for _, n := range names {
		b := filepath.Base(n)
		if b != "go.mod" && b != "composer.lock" {
			continue
		}
		if !fresh {
			if err := deps.Fresh(time.Now()); err != nil {
				return out, append(errs, "Проверка зависимостей: "+err.Error())
			}
			fresh = true
		}
		check, lang := deps.GoMod, "Go"
		if b == "composer.lock" {
			check, lang = deps.ComposerLock, "PHP"
		}
		vs, err := check(files[n])
		if err != nil {
			errs = append(errs, n+": "+err.Error())
			continue
		}
		l := strings.Split(string(files[n]), "\n")
		type group struct {
			first deps.Vuln
			ids   []string
			fixed string
			none  bool
		}
		groups, order := map[string]*group{}, []string{}
		for _, v := range vs { // одна запись на библиотеку, внутри — все её уязвимости
			g := groups[v.Package]
			if g == nil {
				g = &group{first: v}
				groups[v.Package] = g
				order = append(order, v.Package)
			}
			id := v.Adv.CVE
			if id == "" {
				id = v.Adv.ID
			}
			if !slices.Contains(g.ids, id) {
				g.ids = append(g.ids, id)
			}
			if v.Fixed == "" {
				g.none = true
			} else if g.fixed == "" || deps.Compare(v.Fixed, g.fixed) > 0 {
				g.fixed = v.Fixed
			}
		}
		for _, p := range order {
			g := groups[p]
			v := g.first
			list := g.ids
			more := ""
			if len(list) > 5 {
				more = fmt.Sprintf(" и ещё %d", len(list)-5)
				list = list[:5]
			}
			f := make1(rules.Get("deps"), lang, n, v.Line, lineAt(l, v.Line), fmt.Sprintf("%s %s: известных уязвимостей — %d (%s%s)", p, v.Version, len(g.ids), strings.Join(list, ", "), more))
			switch {
			case g.none:
				f.FixCmd = "Исправленной версии нет: замените библиотеку"
			case lang == "Go":
				f.FixCmd = "go get " + p + "@v" + strings.TrimPrefix(g.fixed, "v")
			default:
				f.FixCmd = "composer require " + p + ":^" + strings.TrimPrefix(g.fixed, "v")
			}
			out = append(out, f)
		}
	}
	return out, errs
}
