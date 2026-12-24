package verify_test

import (
	"os"
	"testing"

	"codeguard/internal/deps"
	"codeguard/internal/verify"
	"codeguard/internal/web"
)

func TestMain(m *testing.M) {
	if err := deps.Init(os.TempDir()); err != nil {
		panic(err)
	}
	verify.AccessMatrix = web.AccessMatrix
	os.Exit(m.Run())
}

// Каждое требование спецификации — отдельный тест.
func TestRequirements(t *testing.T) {
	for _, c := range verify.All() {
		t.Run(c.ID, func(t *testing.T) {
			t.Log(c.Result)
			if !c.OK {
				t.Errorf("требование не выполнено: %s", c.Text)
			}
		})
	}
}
