package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"time"

	"codeguard/internal/bench"
	"codeguard/internal/deps"
	"codeguard/internal/gate"
	"codeguard/internal/rules"
	"codeguard/internal/scan"
	"codeguard/internal/store"
	"codeguard/internal/verify"
	"codeguard/internal/web"
)

const usage = `Комплекс проверки кода Go и PHP по стандартам OWASP

  codeguard serve [--port 8090] [--data data]     веб-интерфейс
  codeguard scan [ключи] КАТАЛОГ                  проверка для CI: код возврата 0 — пройдено, 1 — не пройдено
      --project ИМЯ    проект, чьи исключения учитывать
      --base ВЕТКА     учитывать только изменения относительно ветки
      --json ФАЙЛ      сохранить полный отчёт
      --github         показать найденное в запросе на слияние GitHub
  codeguard bench                                 полнота и точность на контрольном наборе
  codeguard verify                                проверка 15 требований
  codeguard update-db                             обновить базу уязвимостей
  codeguard reset-passwords [--data data]         выдать новые пароли
`

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	data := fs.String("data", "data", "каталог данных")
	port := fs.Int("port", 8090, "порт")
	project := fs.String("project", "", "проект")
	base := fs.String("base", "", "базовая ветка")
	jsonOut := fs.String("json", "", "файл отчёта")
	github := fs.Bool("github", false, "вывод для GitHub Actions")
	fs.Parse(os.Args[2:])
	st, err := store.Open(*data)
	if err != nil {
		log.Fatal(err)
	}
	if err := deps.Init(*data); err != nil {
		log.Fatal(err)
	}
	verify.AccessMatrix = web.AccessMatrix
	switch os.Args[1] {
	case "serve":
		serve(st, *port)
	case "reset-passwords":
		passwords(st, true)
	case "update-db":
		if err := deps.Update(); err != nil {
			log.Fatal(err)
		}
		t, g, p := deps.Info()
		fmt.Printf("База обновлена %s: %d записей для Go, %d для PHP\n", t.Format("02.01.2006 15:04"), g, p)
	case "bench":
		r := bench.Run()
		for _, x := range append(append([]bench.Row{r.Total}, r.ByLang...), r.BySource...) {
			fmt.Printf("%-36s полнота %5.1f%% (%d из %d)   ложных %4.1f%% (%d)\n", x.Name, x.Recall(), x.Found, x.Bad, x.FalseShare(), x.Falses)
		}
		if !r.Passed() {
			os.Exit(1)
		}
	case "verify":
		ok := true
		for _, c := range verify.All() {
			mark := "ВЫПОЛНЕНО   "
			if !c.OK {
				mark, ok = "НЕ ВЫПОЛНЕНО", false
			}
			fmt.Printf("%-7s %s  %s\n", c.ID, mark, c.Result)
		}
		if !ok {
			os.Exit(1)
		}
	case "scan":
		if fs.NArg() != 1 {
			fmt.Print(usage)
			os.Exit(2)
		}
		os.Exit(runScan(st, fs.Arg(0), *project, *base, *jsonOut, *github))
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

func passwords(st *store.Store, reset bool) {
	if len(st.Users()) > 0 && !reset {
		return
	}
	fmt.Println("\nПароли созданы случайно и показываются один раз:")
	for _, u := range [][2]string{{"dev", store.Developer}, {"security", store.Security}, {"admin", store.Admin}} {
		p := store.NewPassword()
		if err := st.SetUser(u[0], u[1], p); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("  %-9s %s   (%s)\n", u[0], p, store.RoleName[u[1]])
	}
	fmt.Println()
}

func serve(st *store.Store, port int) {
	passwords(st, false)
	go func() { // база обновляется заранее, чтобы первая проверка не ждала
		if err := deps.Fresh(time.Now()); err != nil {
			log.Print(err)
		}
	}()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	fmt.Printf("Откройте http://%s (остановить: Ctrl+C)\n", addr)
	srv := &http.Server{Addr: addr, Handler: web.New(st), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func runScan(st *store.Store, dir, project, base, jsonOut string, github bool) int {
	changed := map[string]bool{}
	if base != "" {
		out, err := exec.Command("git", "-C", dir, "diff", "--name-only", "--relative", "-z", "--end-of-options", base+"...HEAD").Output()
		if err != nil {
			fmt.Println("Не удалось получить список изменений:", err)
			return 1
		}
		names := strings.Split(strings.Trim(string(out), "\x00"), "\x00")
		if !scan.NeedsScan(names) {
			fmt.Println("Файлы Go и PHP не изменены, проверка не нужна.")
			if github {
				summary("## Проверка не нужна\n\nФайлы Go, PHP и зависимости не изменены.\n")
			}
			return 0
		}
		for _, n := range names {
			changed[n] = true
		}
	}
	files, err := scan.Load(dir)
	if err != nil {
		fmt.Println("Каталог не прочитан:", err)
		return 1
	}
	if project == "" {
		project = dir
	}
	r := scan.Run(files, scan.Options{Disabled: st.Disabled()})
	if base != "" { // BR-01 говорит об уязвимостях в изменениях
		kept := r.Findings[:0]
		for _, f := range r.Findings {
			touched := changed[f.File]
			for _, t := range f.Trace {
				touched = touched || changed[t.File]
			}
			if touched {
				kept = append(kept, f)
			}
		}
		r.Findings = kept
	}
	author := "ci"
	if u, err := user.Current(); err == nil {
		author = u.Username
	}
	d := gate.Evaluate(project, r, st.Exceptions(), time.Now())
	fmt.Printf("Проверено: %d файлов Go, %d файлов PHP, %d строк за %s\n\n", r.GoFiles, r.PHPFiles, r.Lines, r.Duration.Round(time.Millisecond))
	for _, f := range r.Findings {
		note := ""
		if d.Excused[f.ID] {
			note = " [действует исключение]"
		}
		fmt.Printf("%-8s %s:%d  %s (%s, %s)%s\n         %s\n", f.Severity, f.File, f.Line, f.Title, f.CWE, f.OWASP, note, f.Message)
	}
	for _, e := range r.Errors {
		fmt.Println("ОШИБКА  ", e)
	}
	if jsonOut != "" {
		write(jsonOut, map[string]any{"project": project, "author": author, "result": r, "decision": d})
	}
	if github {
		toGitHub(r, d)
	}
	fmt.Printf("\nСтатус: %s\n", strings.ToUpper(d.Status()))
	for _, x := range d.Reasons {
		fmt.Println("  " + x)
	}
	if !d.Passed {
		return 1
	}
	return 0
}

func write(name string, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err == nil {
		err = os.WriteFile(name, b, 0o600)
	}
	if err != nil {
		log.Fatal(err)
	}
}

var (
	ghData = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	ghProp = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
	mdCell = strings.NewReplacer("|", "\\|", "\n", " ", "`", "'", "<", "&lt;", "@", "&#64;")
)

// toGitHub помечает строки кода в запросе на слияние и пишет сводку проверки.
func toGitHub(r scan.Result, d gate.Decision) {
	var b strings.Builder
	title := "✅ Слияние разрешено"
	if !d.Passed {
		title = "❌ Слияние заблокировано"
	}
	b.WriteString("## " + title + "\n\n")
	for _, x := range d.Reasons {
		b.WriteString("- " + x + "\n")
	}
	if len(r.Findings) > 0 {
		b.WriteString("\n| Уровень | Где | Уязвимость | OWASP | Как исправить |\n|---|---|---|---|---|\n")
	}
	for _, f := range r.Findings {
		level := "error"
		if !d.Blocking[f.ID] {
			level = "warning"
		}
		fix := f.FixCmd
		if fix == "" {
			fix = rules.Get(f.Rule).Advice
		}
		fmt.Printf("::%s file=%s,line=%d,title=%s::%s\n", level, ghProp.Replace(f.File), f.Line, ghProp.Replace(f.Title+" ("+f.CWE+")"), ghData.Replace(f.Message+"\n"+fix))
		fmt.Fprintf(&b, "| %s | `%s:%d` | %s (%s) | %s | %s |\n", f.Severity, mdCell.Replace(f.File), f.Line, f.Title, f.CWE, f.OWASP, mdCell.Replace(fix))
	}
	for _, e := range r.Errors {
		fmt.Printf("::error::%s\n", ghData.Replace(e))
		b.WriteString("\n**Ошибка:** " + mdCell.Replace(e) + "\n")
	}
	summary(b.String())
}

func summary(text string) {
	name := os.Getenv("GITHUB_STEP_SUMMARY")
	if name == "" {
		return
	}
	f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Print(err)
		return
	}
	defer f.Close()
	fmt.Fprint(f, text)
}
