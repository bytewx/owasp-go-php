package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"codeguard/internal/store"
)

func TestLockAfterFiveFailures(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	st.SetUser("dev", store.Developer, "correct-horse")
	h := New(st)
	post := func(p string) int {
		r := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"login": {"dev"}, "password": {p}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 5; i++ {
		if c := post("wrong"); c != http.StatusUnauthorized {
			t.Fatalf("попытка %d: %d", i+1, c)
		}
	}
	if c := post("correct-horse"); c != http.StatusTooManyRequests {
		t.Errorf("после пяти ошибок верный пароль принят: %d", c)
	}
}

func TestForeignSiteRejected(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	r := httptest.NewRequest("POST", "/scan", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	New(st).ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("запрос с чужого сайта принят: %d", w.Code)
	}
}
