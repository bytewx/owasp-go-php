// Package web — интерфейс комплекса: проверки, исключения, правила, пользователи.
package web

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeguard/internal/bench"
	"codeguard/internal/demo"
	"codeguard/internal/deps"
	"codeguard/internal/gate"
	"codeguard/internal/rules"
	"codeguard/internal/scan"
	"codeguard/internal/store"
	"codeguard/internal/verify"
)

//go:embed static
var static embed.FS

// Операции комплекса и роли, которым они разрешены (NFR-05).
const (
	OpView    = "просмотр"
	OpScan    = "запуск проверки"
	OpRequest = "запрос исключения"
	OpDecide  = "решение по исключению"
	OpRules   = "изменение правил"
	OpUpdate  = "обновление базы уязвимостей"
	OpVerify  = "контрольные замеры"
	OpUsers   = "управление пользователями"
)

var access = map[string][]string{
	OpView:    {store.Developer, store.Security, store.Admin},
	OpScan:    {store.Developer, store.Security},
	OpRequest: {store.Developer},
	OpDecide:  {store.Security},
	OpRules:   {store.Security},
	OpUpdate:  {store.Security, store.Admin},
	OpVerify:  {store.Developer, store.Security},
	OpUsers:   {store.Admin},
}

func allowed(op, role string) bool {
	for _, r := range access[op] {
		if r == role {
			return true
		}
	}
	return false
}

type session struct {
	login   string
	expires time.Time
}

type server struct {
	st       *store.Store
	mu       sync.Mutex
	sessions map[string]session
	fails    map[string][]time.Time
	tpl      map[string]*template.Template
	bench    *bench.Report
	checks   []verify.Check
	checked  time.Time
}

const (
	sessionTTL = 8 * time.Hour
	maxFails   = 5
	lockFor    = 15 * time.Minute
	maxUpload  = 20 << 20
	maxUnpack  = 100 << 20
)

func New(st *store.Store) http.Handler {
	s := &server{st: st, sessions: map[string]session{}, fails: map[string][]time.Time{}, tpl: map[string]*template.Template{}}
	fn := template.FuncMap{
		"role": func(r string) string { return store.RoleName[r] },
		"dt":   func(t time.Time) string { return t.Local().Format("02.01.2006 15:04") },
		"day":  func(t time.Time) string { return t.Local().Format("02.01.2006") },
		"can":  allowed,
		"rule": rules.Get,
		"ms":   func(d time.Duration) string { return d.Round(time.Millisecond).String() },
		"pct":  func(f float64) string { return strings.Replace(fmt.Sprintf("%.1f%%", f), ".", ",", 1) },
		"now":  time.Now,
		"sev":  strings.ToLower,
	}
	for _, p := range []string{"login", "home", "scan", "exceptions", "rules", "quality", "verify", "users", "message"} {
		s.tpl[p] = template.Must(template.New("").Funcs(fn).ParseFS(static, "static/layout.html", "static/"+p+".html"))
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /style.css", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, static, "static/style.css") })
	m.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) { s.render(w, r, "login", "Вход", nil) })
	m.HandleFunc("POST /login", s.login)
	m.HandleFunc("POST /logout", s.logout)
	m.HandleFunc("GET /{$}", s.need(OpView, s.home))
	m.HandleFunc("POST /scan", s.need(OpScan, s.scan))
	m.HandleFunc("GET /scan/{id}", s.need(OpView, s.showScan))
	m.HandleFunc("GET /scan/{id}/report.json", s.need(OpView, s.scanJSON))
	m.HandleFunc("GET /exceptions", s.need(OpView, s.exceptions))
	m.HandleFunc("POST /exceptions", s.need(OpRequest, s.request))
	m.HandleFunc("POST /exceptions/{id}", s.need(OpDecide, s.decide))
	m.HandleFunc("GET /rules", s.need(OpView, s.rules))
	m.HandleFunc("POST /rules", s.need(OpRules, s.setRule))
	m.HandleFunc("POST /update-db", s.need(OpUpdate, s.updateDB))
	m.HandleFunc("GET /quality", s.need(OpView, s.quality))
	m.HandleFunc("POST /quality", s.need(OpVerify, s.runQuality))
	m.HandleFunc("GET /requirements", s.need(OpView, s.requirements))
	m.HandleFunc("POST /requirements", s.need(OpVerify, s.runRequirements))
	m.HandleFunc("GET /users", s.need(OpUsers, s.users))
	m.HandleFunc("POST /users", s.need(OpUsers, s.saveUser))
	m.HandleFunc("POST /users/delete", s.need(OpUsers, s.deleteUser))
	csrf := http.NewCrossOriginProtection()
	return csrf.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, maxUpload+1<<20)
		m.ServeHTTP(w, r)
	}))
}

type page struct {
	Title, Path string
	User        store.User
	In          bool
	D           any
}

func (s *server) render(w http.ResponseWriter, r *http.Request, name, title string, d any) {
	u, ok := s.current(r)
	var b bytes.Buffer
	if err := s.tpl[name].ExecuteTemplate(&b, "layout", page{title, r.URL.Path, u, ok, d}); err != nil {
		log.Print(err)
		http.Error(w, "Внутренняя ошибка", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	b.WriteTo(w)
}

func (s *server) fail(w http.ResponseWriter, r *http.Request, code int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	s.render(w, r, "message", "Не получилось", msg)
}

// ---- вход и роли

func (s *server) current(r *http.Request) (store.User, bool) {
	c, err := r.Cookie("session")
	if err != nil {
		return store.User{}, false
	}
	s.mu.Lock()
	x, ok := s.sessions[c.Value]
	s.mu.Unlock()
	if !ok || time.Now().After(x.expires) {
		return store.User{}, false
	}
	return s.st.User(x.login)
}

func (s *server) need(op string, h func(http.ResponseWriter, *http.Request, store.User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := s.current(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if !allowed(op, u.Role) {
			log.Printf("отказ: %s (%s), операция «%s»", u.Login, u.Role, op)
			s.fail(w, r, http.StatusForbidden, "Роль «"+store.RoleName[u.Role]+"» не позволяет: "+op+".")
			return
		}
		h(w, r, u)
	}
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	now := time.Now()
	s.mu.Lock()
	recent := s.fails[ip][:0]
	for _, t := range s.fails[ip] {
		if now.Sub(t) < lockFor {
			recent = append(recent, t)
		}
	}
	s.fails[ip] = recent
	locked := len(recent) >= maxFails
	s.mu.Unlock()
	if locked {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, "login", "Вход", "Слишком много неудачных попыток. Повторите через 15 минут.")
		return
	}
	login := strings.TrimSpace(r.FormValue("login"))
	if !s.st.Check(login, r.FormValue("password")) {
		s.mu.Lock()
		s.fails[ip] = append(s.fails[ip], now)
		s.mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "login", "Вход", "Неверный логин или пароль.")
		return
	}
	id := rand.Text()
	s.mu.Lock()
	delete(s.fails, ip)
	s.sessions[id] = session{login, now.Add(sessionTTL)}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "session", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("session"); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "session", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- проверки

func (s *server) home(w http.ResponseWriter, r *http.Request, u store.User) {
	s.render(w, r, "home", "Проверки", map[string]any{"Scans": s.st.Scans(), "Demo": demo.Projects})
}

func (s *server) scan(w http.ResponseWriter, r *http.Request, u store.User) {
	project := strings.TrimSpace(r.FormValue("project"))
	var files scan.Files
	switch r.FormValue("kind") {
	case "demo":
		f, ok := demo.Files(r.FormValue("demo"))
		if !ok {
			s.fail(w, r, http.StatusBadRequest, "Такого учебного проекта нет.")
			return
		}
		project = strings.TrimSuffix(r.FormValue("demo"), "-fixed")
		files = f
	case "code":
		code := r.FormValue("code")
		if strings.TrimSpace(code) == "" {
			s.fail(w, r, http.StatusBadRequest, "Вставьте код для проверки.")
			return
		}
		name := "main.go"
		if r.FormValue("lang") == "php" {
			name = "index.php"
			if !strings.Contains(code, "<?") {
				code = "<?php\n" + code
			}
		} else if !strings.Contains(code, "package ") {
			code = "package main\n" + code
		}
		files = scan.Files{name: []byte(code)}
		if project == "" {
			project = "фрагмент кода"
		}
	case "zip":
		f, h, err := r.FormFile("archive")
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, "Выберите ZIP-архив размером до 20 МБ.")
			return
		}
		defer f.Close()
		files, err = unzip(f, h.Size)
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, err.Error())
			return
		}
		if project == "" {
			project = strings.TrimSuffix(h.Filename, ".zip")
		}
	default:
		s.fail(w, r, http.StatusBadRequest, "Неизвестный способ проверки.")
		return
	}
	res := scan.Run(files, scan.Options{Disabled: s.st.Disabled()})
	if res.GoFiles+res.PHPFiles == 0 && len(res.Findings) == 0 && len(res.Errors) == 0 {
		s.fail(w, r, http.StatusBadRequest, "В проекте нет файлов Go, PHP, go.mod или composer.lock.")
		return
	}
	c, err := s.st.AddScan(project, u.Login, res)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "Результат не сохранён.")
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/scan/%d", c.ID), http.StatusSeeOther)
}

func unzip(f io.ReaderAt, size int64) (scan.Files, error) {
	z, err := zip.NewReader(f, size)
	if err != nil {
		return nil, errors.New("Это не ZIP-архив.")
	}
	out := scan.Files{}
	left := int64(maxUnpack)
	for _, e := range z.File {
		name := strings.TrimPrefix(path.Clean("/"+e.Name), "/")
		if e.FileInfo().IsDir() || strings.HasPrefix(name, "__MACOSX") || !scan.Wanted(name) {
			continue
		}
		rc, err := e.Open()
		if err != nil {
			return nil, errors.New("Архив повреждён.")
		}
		b, err := io.ReadAll(io.LimitReader(rc, left+1))
		rc.Close()
		if err != nil {
			return nil, errors.New("Архив повреждён.")
		}
		if left -= int64(len(b)); left < 0 {
			return nil, errors.New("После распаковки архив больше 100 МБ.")
		}
		out[name] = b
	}
	return out, nil
}

func (s *server) find(w http.ResponseWriter, r *http.Request) (store.Scan, bool) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	c, err := s.st.Scan(id)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "Проверка не найдена.")
		return c, false
	}
	return c, true
}

type item struct {
	scan.Finding
	Rule     rules.Rule
	Ex       rules.Example
	State    string
	Blocking bool
}

func (s *server) showScan(w http.ResponseWriter, r *http.Request, u store.User) {
	c, ok := s.find(w, r)
	if !ok {
		return
	}
	last := true
	for _, o := range s.st.Scans() {
		if o.Project == c.Project && o.ID > c.ID {
			last = false
		}
	}
	state := map[string]string{}
	now := time.Now()
	ex := s.st.Exceptions()
	if last { // срок исключения мог истечь после проверки
		c.Decision = gate.Evaluate(c.Project, c.Result, ex, now)
	}
	for i := len(ex) - 1; i >= 0; i-- {
		if e := ex[i]; e.Project == c.Project {
			state[e.Finding] = e.State(now)
			if e.Active(now) {
				state[e.Finding] = "исключение действует по " + e.LastDay().Format("02.01.2006")
			}
		}
	}
	var items []item
	count := map[string]int{}
	for _, f := range c.Result.Findings {
		count[f.Severity]++
		rl := rules.Get(f.Rule)
		items = append(items, item{f, rl, rl.Example(f.Lang), state[f.ID], c.Decision.Blocking[f.ID]})
	}
	s.render(w, r, "scan", "Проверка № "+strconv.Itoa(c.ID), map[string]any{"Scan": c, "Items": items, "Count": count, "Last": last})
}

func (s *server) scanJSON(w http.ResponseWriter, r *http.Request, u store.User) {
	c, ok := s.find(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="report-%d.json"`, c.ID))
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	e.Encode(c)
}

// ---- исключения

func (s *server) exceptions(w http.ResponseWriter, r *http.Request, u store.User) {
	s.render(w, r, "exceptions", "Исключения", s.st.Exceptions())
}

func (s *server) request(w http.ResponseWriter, r *http.Request, u store.User) {
	id, _ := strconv.Atoi(r.FormValue("scan"))
	c, err := s.st.Scan(id)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "Проверка не найдена.")
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if len([]rune(reason)) < 10 {
		s.fail(w, r, http.StatusBadRequest, "Опишите причину: не меньше 10 символов.")
		return
	}
	for _, f := range c.Result.Findings {
		if f.ID != r.FormValue("finding") {
			continue
		}
		err := s.st.Request(gate.Exception{Project: c.Project, Finding: f.ID, Title: f.Title, Where: fmt.Sprintf("%s:%d", f.File, f.Line), Reason: reason, Author: c.Author, Requester: u.Login})
		if err != nil {
			s.fail(w, r, http.StatusConflict, "Запрос не создан: "+err.Error()+".")
			return
		}
		http.Redirect(w, r, "/exceptions", http.StatusSeeOther)
		return
	}
	s.fail(w, r, http.StatusNotFound, "Уязвимость не найдена.")
}

func (s *server) decide(w http.ResponseWriter, r *http.Request, u store.User) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	if err := s.st.Decide(id, u.Login, r.FormValue("decision") == "approve"); err != nil {
		s.fail(w, r, http.StatusConflict, "Решение не принято: "+err.Error()+".")
		return
	}
	http.Redirect(w, r, "/exceptions", http.StatusSeeOther)
}

// ---- правила и база уязвимостей

func (s *server) rules(w http.ResponseWriter, r *http.Request, u store.User) {
	t, g, p := deps.Info()
	s.render(w, r, "rules", "Правила", map[string]any{"Rules": append(append([]rules.Rule{}, rules.All...), rules.WeakHash), "Off": s.st.Disabled(), "Fetched": t, "Go": g, "PHP": p, "Old": time.Since(t) > deps.MaxAge})
}

func (s *server) setRule(w http.ResponseWriter, r *http.Request, u store.User) {
	id := r.FormValue("id")
	if id != rules.WeakHash.ID && rules.Get(id).ID != id {
		s.fail(w, r, http.StatusBadRequest, "Такого правила нет.")
		return
	}
	if err := s.st.SetRule(id, r.FormValue("on") == "1"); err != nil {
		s.fail(w, r, http.StatusInternalServerError, "Правило не сохранено.")
		return
	}
	log.Printf("правило %s: включено=%v, изменил %s", id, r.FormValue("on") == "1", u.Login)
	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

func (s *server) updateDB(w http.ResponseWriter, r *http.Request, u store.User) {
	if err := deps.Update(); err != nil {
		s.fail(w, r, http.StatusBadGateway, "База не обновлена: "+err.Error())
		return
	}
	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

// ---- замеры

func (s *server) quality(w http.ResponseWriter, r *http.Request, u store.User) {
	s.mu.Lock()
	b := s.bench
	s.mu.Unlock()
	s.render(w, r, "quality", "Полнота и точность", b)
}

func (s *server) runQuality(w http.ResponseWriter, r *http.Request, u store.User) {
	b := bench.Run()
	s.mu.Lock()
	s.bench = &b
	s.mu.Unlock()
	http.Redirect(w, r, "/quality", http.StatusSeeOther)
}

func (s *server) requirements(w http.ResponseWriter, r *http.Request, u store.User) {
	s.mu.Lock()
	c, t := s.checks, s.checked
	s.mu.Unlock()
	n := 0
	for _, x := range c {
		if x.OK {
			n++
		}
	}
	s.render(w, r, "verify", "Требования", map[string]any{"Checks": c, "At": t, "OK": n})
}

func (s *server) runRequirements(w http.ResponseWriter, r *http.Request, u store.User) {
	c := verify.All()
	s.mu.Lock()
	s.checks, s.checked = c, time.Now()
	s.mu.Unlock()
	http.Redirect(w, r, "/requirements", http.StatusSeeOther)
}

// ---- пользователи

func (s *server) users(w http.ResponseWriter, r *http.Request, u store.User) {
	s.render(w, r, "users", "Пользователи", s.st.Users())
}

func (s *server) saveUser(w http.ResponseWriter, r *http.Request, u store.User) {
	login := strings.TrimSpace(r.FormValue("login"))
	if login == u.Login && r.FormValue("role") != store.Admin {
		s.fail(w, r, http.StatusBadRequest, "Нельзя снять роль администратора с самого себя.")
		return
	}
	if err := s.st.SetUser(login, r.FormValue("role"), r.FormValue("password")); err != nil {
		s.fail(w, r, http.StatusBadRequest, "Пользователь не сохранён: "+err.Error()+".")
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (s *server) deleteUser(w http.ResponseWriter, r *http.Request, u store.User) {
	if r.FormValue("login") == u.Login {
		s.fail(w, r, http.StatusBadRequest, "Нельзя удалить самого себя.")
		return
	}
	if err := s.st.DeleteUser(r.FormValue("login")); err != nil {
		s.fail(w, r, http.StatusNotFound, "Пользователь не найден.")
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}
