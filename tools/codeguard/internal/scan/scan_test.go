package scan

import (
	"strings"
	"testing"
)

func rulesOf(r Result) string {
	var l []string
	for _, f := range r.Findings {
		l = append(l, f.Rule)
	}
	return strings.Join(l, ",")
}

func TestSecrets(t *testing.T) {
	for _, c := range []struct {
		name, value string
		want        bool
	}{
		{"password", "Qw3rty-prod", true}, {"apiKey", "k9F2mQ71xLp0", true}, {"x", "AKIA" + "ABCDEFGHIJKLMNOP", true}, {"", "app:S3cure-Pa55@tcp(db)/x", true},
		{"password", "password", false}, {"passwordField", "pwd_1", false}, {"token", "${TOKEN}", false}, {"password", "changeme1", false}, {"title", "Qw3rty-prod", false}, {"password", "Введите пароль", false}, {"password", "", false},
	} {
		if got := IsSecret(c.name, c.value); got != c.want {
			t.Errorf("IsSecret(%q, %q) = %v", c.name, c.value, got)
		}
	}
}

func TestInterprocedural(t *testing.T) {
	r := Run(Files{
		"a.php": []byte("<?php\nfunction wrap($x) { return trim($x); }\nshow(wrap($_GET['a']));\n"),
		"b.php": []byte("<?php\nfunction show($y) {\n  echo $y;\n}\n"),
	}, Options{Offline: true})
	if rulesOf(r) != "xss" || r.Findings[0].File != "b.php" || len(r.Findings[0].Trace) < 3 {
		t.Errorf("путь через два файла не найден: %+v", r.Findings)
	}
}

func TestHTMLContext(t *testing.T) {
	r := Run(Files{"a.php": []byte("<p><?= htmlspecialchars($_GET['a']) ?></p>\n<script>var x = <?= htmlspecialchars($_GET['b']) ?>;</script>\n")}, Options{Offline: true})
	if rulesOf(r) != "xss" || r.Findings[0].Line != 2 {
		t.Errorf("в тексте страницы htmlspecialchars достаточно, внутри скрипта — нет: %+v", r.Findings)
	}
}

func TestFingerprintStable(t *testing.T) {
	a := Run(Files{"a.php": []byte("<?php\necho $_GET['a'];\n")}, Options{Offline: true})
	b := Run(Files{"a.php": []byte("<?php\n\n// новая строка\necho $_GET['a'];\n")}, Options{Offline: true})
	if a.Findings[0].ID != b.Findings[0].ID {
		t.Error("отпечаток изменился при сдвиге строк")
	}
}

func TestDisabledRule(t *testing.T) {
	r := Run(Files{"a.php": []byte("<?php\necho $_GET['a'];\n")}, Options{Offline: true, Disabled: map[string]bool{"xss": true}})
	if len(r.Findings) != 0 {
		t.Error("отключённое правило сработало")
	}
}
