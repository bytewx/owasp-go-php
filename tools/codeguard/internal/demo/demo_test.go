package demo

import (
	"testing"

	"codeguard/internal/deps"
	"codeguard/internal/scan"
)

func TestProjects(t *testing.T) {
	if err := deps.Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"shop-go": 8, "shop-go-fixed": 0, "shop-php": 9, "shop-php-fixed": 0, "broken-php": 0}
	for _, p := range Projects {
		f, ok := Files(p.ID)
		if !ok || len(f) == 0 {
			t.Fatalf("%s: файлы не вшиты", p.ID)
		}
		if r := scan.Run(f, scan.Options{Offline: true}); len(r.Findings) != want[p.ID] {
			t.Errorf("%s: найдено %d, ожидалось %d", p.ID, len(r.Findings), want[p.ID])
		}
	}
}
