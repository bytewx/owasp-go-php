package main

import (
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
)

const dbPassword = "Shop-2026-Qw7"

var db *sql.DB

func main() {
	var err error
	db, err = sql.Open("mysql", "shop:"+dbPassword+"@tcp(db:3306)/shop")
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/goods", goods)
	http.HandleFunc("/invoice", invoice)
	http.HandleFunc("/ping", ping)
	http.HandleFunc("/register", register)
	log.Fatal(http.ListenAndServe(":8080", nil))
}

// Поиск товара: значение проходит через две функции.
func goods(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := findGoods(name)
	if err != nil {
		http.Error(w, "ошибка", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	fmt.Fprintf(w, "<h1>Результаты: %s</h1>", name)
}

func findGoods(name string) (*sql.Rows, error) {
	query := "SELECT id, title FROM goods WHERE title LIKE '%" + name + "%'"
	return db.Query(query)
}

func invoice(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile("invoices/" + r.FormValue("file"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Write(data)
}

func ping(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+r.FormValue("host")).Output()
	w.Header().Set("Content-Type", "text/plain")
	w.Write(out)
}

func register(w http.ResponseWriter, r *http.Request) {
	password := r.PostFormValue("password")
	sum := md5.Sum([]byte(password))
	db.Exec("INSERT INTO users(login, pass) VALUES (?, ?)", r.PostFormValue("login"), hex.EncodeToString(sum[:]))
}
