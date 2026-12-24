// Package bench измеряет полноту и долю ложных срабатываний
// на контрольном наборе с известными ответами (NFR-01, NFR-02).
package bench

import (
	"embed"
	"sort"
	"strings"
	"time"

	"codeguard/internal/scan"
)

//go:embed own ext
var samples embed.FS

type Case struct {
	Name, Class, Lang, Source string
	Bad                       bool // в примере есть уязвимость
	Found                     bool // комплекс её нашёл
	Error                     string
	Code                      string
}

func (c Case) OK() bool { return c.Bad == c.Found && c.Error == "" }

type Row struct {
	Name                     string
	Bad, Found, Good, Falses int
}

func (r Row) Recall() float64 { return pct(r.Found, r.Bad) }

// FalseShare — доля ложных среди всех срабатываний.
func (r Row) FalseShare() float64 { return pct(r.Falses, r.Falses+r.Found) }

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}

type Report struct {
	Cases    []Case
	Total    Row
	ByLang   []Row
	ByClass  []Row
	BySource []Row
	Duration time.Duration
	At       time.Time
}

const (
	MinRecall = 80.0
	MaxFalse  = 20.0
)

func (r Report) Passed() bool {
	return r.Total.Recall() >= MinRecall && r.Total.FalseShare() <= MaxFalse
}

func Run() Report {
	rep := Report{At: time.Now()}
	rows := map[string]map[string]*Row{"l": {}, "c": {}, "s": {}}
	rep.Total.Name = "Весь набор"
	for _, dir := range []string{"own", "ext"} {
		es, _ := samples.ReadDir(dir)
		for _, e := range es {
			if !strings.HasSuffix(e.Name(), ".txt") {
				continue
			}
			b, _ := samples.ReadFile(dir + "/" + e.Name())
			n := strings.TrimSuffix(e.Name(), ".txt")
			p := strings.SplitN(n, "_", 3)
			c := Case{Name: n, Bad: p[0] == "bad", Class: p[1], Lang: "Go", Source: "Собственные примеры", Code: string(b)}
			file := "main.go"
			if strings.HasSuffix(n, ".php") {
				c.Lang, file = "PHP", "index.php"
			}
			if dir == "ext" {
				c.Source = "Тесты gosec (Go)"
				if c.Lang == "PHP" {
					c.Source = "Набор Stivalet / NIST SARD (PHP)"
				}
			}
			res := scan.Run(scan.Files{file: b}, scan.Options{Offline: true})
			rep.Duration += res.Duration
			for _, f := range res.Findings {
				if f.Rule == c.Class {
					c.Found = true
				}
			}
			c.Error = strings.Join(res.Errors, "; ")
			rep.Cases = append(rep.Cases, c)
			for _, r := range []*Row{&rep.Total, row(rows["l"], c.Lang), row(rows["c"], c.Class), row(rows["s"], c.Source)} {
				if c.Bad {
					r.Bad++
					if c.Found {
						r.Found++
					}
				} else {
					r.Good++
					if c.Found {
						r.Falses++
					}
				}
			}
		}
	}
	rep.ByLang, rep.ByClass, rep.BySource = list(rows["l"]), list(rows["c"]), list(rows["s"])
	sort.Slice(rep.Cases, func(i, j int) bool { return rep.Cases[i].Name < rep.Cases[j].Name })
	return rep
}

func row(m map[string]*Row, n string) *Row {
	if m[n] == nil {
		m[n] = &Row{Name: n}
	}
	return m[n]
}

func list(m map[string]*Row) []Row {
	var out []Row
	for _, r := range m {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
