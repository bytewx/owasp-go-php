// Команда собирает начальный снимок базы уязвимостей для вшивания в программу.
package main

import (
	"log"
	"os"
	"path/filepath"
	"time"

	"codeguard/internal/deps"
)

func main() {
	db := &deps.DB{Fetched: time.Now(), Go: map[string][]deps.Advisory{}, PHP: map[string][]deps.Advisory{}}
	files, _ := filepath.Glob(os.Args[1] + "/data/osv/*.json")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		db.AddGo(b)
	}
	files, _ = filepath.Glob(os.Args[2] + "/*/*/*.yaml")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		db.AddPHP(string(b), filepath.Base(f))
	}
	f, err := os.Create("internal/deps/snapshot.json.gz")
	if err != nil {
		log.Fatal(err)
	}
	if err := db.Write(f); err != nil {
		log.Fatal(err)
	}
	log.Println(len(db.Go), len(db.PHP))
}
