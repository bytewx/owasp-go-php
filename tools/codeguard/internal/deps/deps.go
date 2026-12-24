// Package deps ищет известные уязвимости в go.mod и composer.lock.
// Данные: Go Vulnerability Database и FriendsOfPHP/security-advisories.
package deps

import (
	"archive/tar"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Range struct {
	From string `json:"f,omitempty"` // включительно
	To   string `json:"t,omitempty"` // не включая; пусто — исправления нет
}

type Advisory struct {
	ID     string  `json:"id"`
	CVE    string  `json:"cve,omitempty"`
	Title  string  `json:"title"`
	Ranges []Range `json:"r"`
	Alt    []Alt   `json:"alt,omitempty"` // условия Composer
	Link   string  `json:"link,omitempty"`
}

type Alt []string // все условия одной ветки: ">=6", "<6.2.1"

type DB struct {
	Fetched time.Time             `json:"fetched"`
	Go      map[string][]Advisory `json:"go"`
	PHP     map[string][]Advisory `json:"php"`
}

type Vuln struct {
	Package, Version, Fixed string
	Adv                     Advisory
	Line                    int
}

//go:embed snapshot.json.gz
var snapshot []byte

var (
	mu      sync.Mutex
	current *DB
	dataDir string
)

// MaxAge — требование NFR-07: данные не старше 24 часов.
const MaxAge = 24 * time.Hour

func Init(dir string) error {
	mu.Lock()
	defer mu.Unlock()
	dataDir = dir
	if f, err := os.Open(filepath.Join(dir, "vulndb.json.gz")); err == nil {
		defer f.Close()
		if db, err := read(f); err == nil {
			current = db
			return nil
		}
	}
	db, err := read(strings.NewReader(string(snapshot)))
	if err != nil {
		return err
	}
	current = db
	return nil
}

func read(r io.Reader) (*DB, error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	var db DB
	return &db, json.NewDecoder(z).Decode(&db)
}

func Info() (fetched time.Time, goN, phpN int) {
	mu.Lock()
	defer mu.Unlock()
	if current == nil {
		return
	}
	for _, a := range current.Go {
		goN += len(a)
	}
	for _, a := range current.PHP {
		phpN += len(a)
	}
	return current.Fetched, goN, phpN
}

// Fresh обновляет базу, если ей больше суток. Ошибка обновления возвращается:
// по устаревшим данным нельзя сказать «уязвимостей нет».
func Fresh(now time.Time) error {
	t, _, _ := Info()
	if now.Sub(t) <= MaxAge {
		return nil
	}
	if err := Update(); err != nil {
		return fmt.Errorf("база уязвимостей от %s старше 24 часов, обновить её не удалось: %w", t.Local().Format("02.01.2006 15:04"), err)
	}
	return nil
}

const (
	goSource  = "https://codeload.github.com/golang/vulndb/tar.gz/refs/heads/master"
	phpSource = "https://codeload.github.com/FriendsOfPHP/security-advisories/tar.gz/refs/heads/master"
)

func Update() error {
	db := &DB{Fetched: time.Now(), Go: map[string][]Advisory{}, PHP: map[string][]Advisory{}}
	if err := fetch(goSource, func(name string, b []byte) {
		if strings.Contains(name, "/data/osv/") && strings.HasSuffix(name, ".json") {
			db.AddGo(b)
		}
	}); err != nil {
		return err
	}
	if err := fetch(phpSource, func(name string, b []byte) {
		if strings.HasSuffix(name, ".yaml") && strings.Count(name, "/") == 3 {
			db.AddPHP(string(b), filepath.Base(name))
		}
	}); err != nil {
		return err
	}
	if len(db.Go) < 100 || len(db.PHP) < 50 {
		return errors.New("получены неполные данные")
	}
	mu.Lock()
	defer mu.Unlock()
	current = db
	if dataDir == "" {
		return nil
	}
	f, err := os.Create(filepath.Join(dataDir, "vulndb.json.gz"))
	if err != nil {
		return err
	}
	defer f.Close()
	return db.Write(f)
}

func (db *DB) Write(w io.Writer) error {
	z := gzip.NewWriter(w)
	if err := json.NewEncoder(z).Encode(db); err != nil {
		return err
	}
	return z.Close()
}

func fetch(url string, fn func(string, []byte)) error {
	c := &http.Client{Timeout: 3 * time.Minute}
	r, err := c.Get(url)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("сервер ответил %s", r.Status)
	}
	z, err := gzip.NewReader(r.Body)
	if err != nil {
		return err
	}
	t := tar.NewReader(z)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || h.Size > 5<<20 || !(strings.HasSuffix(h.Name, ".json") || strings.HasSuffix(h.Name, ".yaml")) {
			continue
		}
		b, err := io.ReadAll(t)
		if err != nil {
			return err
		}
		fn(h.Name, b)
	}
}

func (db *DB) AddGo(b []byte) {
	var o struct {
		ID, Summary, Withdrawn string
		Aliases                []string
		Affected               []struct {
			Package struct{ Name string }
			Ranges  []struct {
				Events []struct{ Introduced, Fixed string }
			}
		}
	}
	if json.Unmarshal(b, &o) != nil || o.Withdrawn != "" {
		return
	}
	cve := ""
	for _, a := range o.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			cve = a
			break
		}
	}
	for _, af := range o.Affected {
		a := Advisory{ID: o.ID, CVE: cve, Title: o.Summary, Link: "https://pkg.go.dev/vuln/" + o.ID}
		for _, r := range af.Ranges {
			var cur *Range
			for _, e := range r.Events {
				if e.Introduced != "" {
					a.Ranges = append(a.Ranges, Range{From: e.Introduced})
					cur = &a.Ranges[len(a.Ranges)-1]
				} else if e.Fixed != "" && cur != nil {
					cur.To = e.Fixed
				}
			}
		}
		db.Go[af.Package.Name] = append(db.Go[af.Package.Name], a)
	}
}

var (
	yTitle = regexp.MustCompile(`(?m)^title:\s*(.+)$`)
	yLink  = regexp.MustCompile(`(?m)^link:\s*(\S+)`)
	yCVE   = regexp.MustCompile(`(?m)^cve:\s*(CVE-[\d-]+)`)
	yRef   = regexp.MustCompile(`(?m)^reference:\s*['"]?composer://([^\s'"]+)`)
	yVer   = regexp.MustCompile(`(?m)^\s+versions:\s*\[([^\]]*)\]`)
)

func one(r *regexp.Regexp, s string) string {
	if m := r.FindStringSubmatch(s); m != nil {
		return strings.Trim(strings.TrimSpace(m[1]), `'"`)
	}
	return ""
}

func (db *DB) AddPHP(s, file string) {
	p := strings.ToLower(one(yRef, s))
	if p == "" {
		return
	}
	a := Advisory{CVE: one(yCVE, s), Title: one(yTitle, s), Link: one(yLink, s), ID: strings.TrimSuffix(file, ".yaml")}
	for _, m := range yVer.FindAllStringSubmatch(s, -1) {
		var alt Alt
		for _, c := range strings.Split(m[1], ",") {
			if c = strings.Trim(strings.TrimSpace(c), `'"`); c != "" {
				alt = append(alt, c)
			}
		}
		if len(alt) > 0 {
			a.Alt = append(a.Alt, alt)
		}
	}
	db.PHP[p] = append(db.PHP[p], a)
}

// ---- версии

func split(v string) (nums []int, pre string) {
	v = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "v"), "V")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v, pre = v[:i], v[i+1:]
	}
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		nums = append(nums, n)
	}
	return
}

func Compare(a, b string) int {
	x, px := split(a)
	y, py := split(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			if p < q {
				return -1
			}
			return 1
		}
	}
	switch {
	case px == py:
		return 0
	case px == "":
		return 1
	case py == "":
		return -1
	}
	as, bs := strings.Split(px, "."), strings.Split(py, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		n, e1 := strconv.Atoi(as[i])
		m, e2 := strconv.Atoi(bs[i])
		if e1 == nil && e2 == nil {
			if n != m {
				if n < m {
					return -1
				}
				return 1
			}
			continue
		}
		if c := strings.Compare(as[i], bs[i]); c != 0 {
			return c
		}
	}
	return len(as) - len(bs)
}

func (a Advisory) affects(v string) (bool, string) {
	for _, r := range a.Ranges {
		if (r.From == "0" || Compare(v, r.From) >= 0) && (r.To == "" || Compare(v, r.To) < 0) {
			return true, r.To
		}
	}
	for _, alt := range a.Alt {
		ok, fixed := true, ""
		for _, c := range alt {
			i := strings.IndexFunc(c, func(r rune) bool { return r == 'v' || r >= '0' && r <= '9' })
			if i < 0 {
				ok = false
				break
			}
			d := Compare(v, c[i:])
			switch c[:i] {
			case "<":
				ok = ok && d < 0
				fixed = c[i:]
			case "<=":
				ok = ok && d <= 0
			case ">":
				ok = ok && d > 0
			case ">=":
				ok = ok && d >= 0
			default:
				ok = ok && d == 0
			}
		}
		if ok {
			return true, fixed
		}
	}
	return false, ""
}

func match(m map[string][]Advisory, name, ver string, line int) []Vuln {
	var out []Vuln
	for _, a := range m[name] {
		if ok, fixed := a.affects(ver); ok {
			out = append(out, Vuln{name, ver, fixed, a, line})
		}
	}
	return out
}

var goReq = regexp.MustCompile(`^\s*(?:require\s+)?([\w.~/-]+\.[\w.~/-]+)\s+(v\d[^\s]*)`)

// GoMod проверяет зависимости из go.mod.
func GoMod(src []byte) ([]Vuln, error) {
	mu.Lock()
	defer mu.Unlock()
	if !regexp.MustCompile(`(?m)^module\s+\S+`).Match(src) {
		return nil, errors.New("в go.mod нет строки module")
	}
	var out []Vuln
	for i, l := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "//") || strings.Contains(l, "=>") || strings.HasPrefix(strings.TrimSpace(l), "exclude") {
			continue
		}
		if m := goReq.FindStringSubmatch(l); m != nil {
			out = append(out, match(current.Go, m[1], m[2], i+1)...)
		}
	}
	return out, nil
}

// ComposerLock проверяет зависимости из composer.lock.
func ComposerLock(src []byte) ([]Vuln, error) {
	mu.Lock()
	defer mu.Unlock()
	type pkg struct{ Name, Version string }
	var f struct {
		Packages    []pkg
		PackagesDev []pkg `json:"packages-dev"`
	}
	if err := json.Unmarshal(src, &f); err != nil {
		return nil, fmt.Errorf("composer.lock не разобран: %w", err)
	}
	var out []Vuln
	for _, p := range append(f.Packages, f.PackagesDev...) {
		line := 1
		if i := strings.Index(string(src), `"`+p.Name+`"`); i >= 0 {
			line += strings.Count(string(src[:i]), "\n")
		}
		out = append(out, match(current.PHP, strings.ToLower(p.Name), p.Version, line)...)
	}
	return out, nil
}
