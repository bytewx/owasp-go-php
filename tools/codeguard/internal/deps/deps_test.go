package deps

import (
	"testing"
	"time"
)

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"v1.2.3", "1.2.4", -1}, {"1.10.0", "1.9.9", 1}, {"1.0.0-rc.1", "1.0.0", -1}, {"v3.2.0+incompatible", "3.2.0", 0}, {"2.0", "2.0.0", 0}, {"1.0.0-rc.2", "1.0.0-rc.10", -1}} {
		if got := Compare(c.a, c.b); (got < 0) != (c.want < 0) || (got > 0) != (c.want > 0) {
			t.Errorf("Compare(%s, %s) = %d", c.a, c.b, got)
		}
	}
}

func TestStaleIsError(t *testing.T) {
	Init(t.TempDir())
	if err := Fresh(time.Now()); err != nil {
		t.Skip("вшитая база старше суток, обновление проверяется отдельно: ", err)
	}
	mu.Lock()
	old := current.Fetched
	current.Fetched = time.Now().Add(-25 * time.Hour)
	mu.Unlock()
	defer func() { current.Fetched = old }()
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1") // сеть недоступна
	if err := Fresh(time.Now()); err == nil {
		t.Error("устаревшая база без обновления должна давать ошибку")
	}
}
