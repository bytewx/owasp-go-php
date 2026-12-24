package bench

import "testing"

func TestRequirementNFR01NFR02(t *testing.T) {
	r := Run()
	for _, x := range append(append(append([]Row{r.Total}, r.ByLang...), r.ByClass...), r.BySource...) {
		t.Logf("%-34s найдено %d/%d (%.1f%%), ложных %d из %d безопасных, доля ложных %.1f%%", x.Name, x.Found, x.Bad, x.Recall(), x.Falses, x.Good, x.FalseShare())
	}
	for _, c := range r.Cases {
		if !c.OK() {
			t.Logf("  неверно: %s %s", c.Name, c.Error)
		}
	}
	if !r.Passed() {
		t.Errorf("пороги не выполнены: полнота %.1f%%, доля ложных %.1f%%", r.Total.Recall(), r.Total.FalseShare())
	}
}
