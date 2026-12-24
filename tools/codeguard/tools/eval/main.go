// Команда проверяет анализатор на внешних наборах примеров.
package main

import (
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"codeguard/internal/scan"
)

func main() {
	seed := flag.Int64("seed", 1, "")
	n := flag.Int("n", 100, "")
	root := flag.String("root", "../ext/PHP-Vulnerability-test-suite", "")
	goroot := flag.String("gosec", "../ext/gosec/testutils", "")
	v := flag.Bool("v", false, "")
	flag.Parse()
	type set struct{ dir, rule, re string }
	sets := []set{{"Injection/CWE_89", "sqli", "."}, {"Injection/CWE_78", "cmd", "."}, {"Injection/CWE_98", "path", "."},
		{"XSS/CWE_79", "xss", `Use_untrusted_data(-div|-body|_attribute-Double|_attribute-simple)`}}
	for _, s := range sets {
		re := regexp.MustCompile(s.re)
		var c [2]int
		var tot [2]int
		why := map[string]int{}
		for i, k := range []string{"unsafe", "safe"} {
			fs, _ := filepath.Glob(filepath.Join(*root, s.dir, k, "*.php"))
			var l []string
			for _, f := range fs {
				if re.MatchString(f) {
					l = append(l, f)
				}
			}
			sort.Strings(l)
			r := rand.New(rand.NewSource(*seed))
			r.Shuffle(len(l), func(a, b int) { l[a], l[b] = l[b], l[a] })
			if len(l) > *n {
				l = l[:*n]
			}
			for _, f := range l {
				b, _ := os.ReadFile(f)
				res := scan.Run(scan.Files{"a.php": b}, scan.Options{Offline: true})
				if len(res.Errors) > 0 {
					fmt.Println(f, res.Errors)
				}
				hit := false
				for _, x := range res.Findings {
					hit = hit || x.Rule == s.rule
				}
				tot[i]++
				if hit {
					c[i]++
				}
				if hit == (i == 1) {
					p := strings.Split(filepath.Base(f), "__")
					why[k+" "+strings.Join(p[1:3], " | ")+" | "+p[3]]++
				}
			}
		}
		fmt.Printf("%s: найдено %d/%d, ложных %d/%d\n", s.rule, c[0], tot[0], c[1], tot[1])
		if *v {
			var ks []string
			for k, x := range why {
				ks = append(ks, fmt.Sprintf("  %3d %s", x, k))
			}
			sort.Strings(ks)
			fmt.Println(strings.Join(ks, "\n"))
		}
	}
	gs := map[string]string{"g701": "sqli", "g702": "cmd", "g703": "path", "g704": "ssrf", "g705": "xss"}
	re := regexp.MustCompile("(?s)\\{\\[\\]string\\{(.*?)\\}, (\\d+), gosec\\.NewConfig")
	for _, g := range []string{"g701", "g702", "g703", "g704", "g705"} {
		b, _ := os.ReadFile(filepath.Join(*goroot, g+"_samples.go"))
		var c, tot [2]int
		for i, m := range re.FindAllStringSubmatch(string(b), -1) {
			want, _ := strconv.Atoi(m[2])
			fs := scan.Files{}
			for j, p := range strings.Split(m[1], "`") {
				if j%2 == 1 {
					fs[fmt.Sprintf("a%d.go", j)] = []byte(p)
				}
			}
			res := scan.Run(fs, scan.Options{Offline: true})
			hit := false
			for _, x := range res.Findings {
				hit = hit || x.Rule == gs[g]
			}
			k := 0
			if want == 0 {
				k = 1
			}
			tot[k]++
			if hit {
				c[k]++
			}
			if hit == (want == 0) && *v || len(res.Errors) > 0 {
				fmt.Println("---", g, i, "ожидалось", want, res.Errors, m[1])
			}
		}
		fmt.Printf("%s %s: найдено %d/%d, ложных %d/%d\n", g, gs[g], c[0], tot[0], c[1], tot[1])
	}
}
