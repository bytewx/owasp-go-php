package main

import (
	"fmt"
	"html"
	"net/http"
)

// Поиск товаров по названию.
func search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	rows, err := db.Query("SELECT id, title FROM goods WHERE title = ?", q)
	if err != nil {
		http.Error(w, "ошибка", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	fmt.Fprintf(w, "<h1>Поиск: %s</h1>", html.EscapeString(q))
}
