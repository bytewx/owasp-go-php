package main

import (
	"database/sql"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/crypto/bcrypt"
)

var db *sql.DB

func main() {
	var err error
	db, err = sql.Open("mysql", "shop:"+os.Getenv("DB_PASSWORD")+"@tcp(db:3306)/shop")
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/goods", goods)
	http.HandleFunc("/invoice", invoice)
	http.HandleFunc("/ping", ping)
	http.HandleFunc("/register", register)
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func goods(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := findGoods(name)
	if err != nil {
		http.Error(w, "ошибка", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	fmt.Fprintf(w, "<h1>Результаты: %s</h1>", html.EscapeString(name))
}

func findGoods(name string) (*sql.Rows, error) {
	return db.Query("SELECT id, title FROM goods WHERE title LIKE ?", "%"+name+"%")
}

func invoice(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.FormValue("file"))
	data, err := os.ReadFile(filepath.Join("invoices", name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Write(data)
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	if net.ParseIP(host) == nil {
		http.Error(w, "нужен IP-адрес", http.StatusBadRequest)
		return
	}
	out, _ := exec.Command("ping", "-c", "1", host).Output()
	w.Header().Set("Content-Type", "text/plain")
	w.Write(out)
}

func register(w http.ResponseWriter, r *http.Request) {
	hash, err := bcrypt.GenerateFromPassword([]byte(r.PostFormValue("password")), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "ошибка", http.StatusInternalServerError)
		return
	}
	db.Exec("INSERT INTO users(login, pass) VALUES (?, ?)", r.PostFormValue("login"), string(hash))
}
