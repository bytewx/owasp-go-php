package web

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"

	"codeguard/internal/store"
)

// matrix повторяет таблицу доступа из спецификации независимо от кода сервера.
var matrix = []struct {
	op, method, path string
	form             url.Values
	roles            string // d — разработчик, s — специалист по ИБ, a — администратор
}{
	{OpView, "GET", "/", nil, "dsa"},
	{OpScan, "POST", "/scan", url.Values{"kind": {"demo"}, "demo": {"shop-php-fixed"}}, "ds"},
	{OpRequest, "POST", "/exceptions", url.Values{"scan": {"0"}}, "d"},
	{OpDecide, "POST", "/exceptions/0", url.Values{"decision": {"approve"}}, "s"},
	{OpRules, "POST", "/rules", url.Values{"id": {"sqli"}, "on": {"1"}}, "s"},
	{OpVerify, "POST", "/quality", nil, "ds"},
	{OpUsers, "GET", "/users", nil, "a"},
	{"удаление пользователя", "POST", "/users/delete", url.Values{"login": {"nobody"}}, "a"},
}

// AccessMatrix поднимает отдельный сервер с временными данными и проверяет
// каждое сочетание «роль × операция» настоящим HTTP-запросом.
func AccessMatrix() (ok, total int, err error) {
	dir, err := os.MkdirTemp("", "matrix")
	if err != nil {
		return 0, 0, err
	}
	defer os.RemoveAll(dir)
	st, err := store.Open(dir)
	if err != nil {
		return 0, 0, err
	}
	out := log.Writer()
	log.SetOutput(io.Discard) // ожидаемые отказы не засоряют журнал
	defer log.SetOutput(out)
	srv := httptest.NewServer(New(st))
	defer srv.Close()
	for role, letter := range map[string]string{store.Developer: "d", store.Security: "s", store.Admin: "a"} {
		p := store.NewPassword()
		if err := st.SetUser(role, role, p); err != nil {
			return ok, total, err
		}
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		r, err := c.PostForm(srv.URL+"/login", url.Values{"login": {role}, "password": {p}})
		if err != nil {
			return ok, total, err
		}
		r.Body.Close()
		if r.StatusCode != http.StatusSeeOther {
			return ok, total, fmt.Errorf("вход не выполнен: %s", r.Status)
		}
		for _, m := range matrix {
			var r *http.Response
			if m.method == "GET" {
				r, err = c.Get(srv.URL + m.path)
			} else {
				r, err = c.PostForm(srv.URL+m.path, m.form)
			}
			if err != nil {
				return ok, total, err
			}
			r.Body.Close()
			total++
			if (r.StatusCode != http.StatusForbidden) == strings.Contains(m.roles, letter) {
				ok++
			}
		}
	}
	return ok, total, nil
}
