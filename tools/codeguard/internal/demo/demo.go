// Package demo содержит учебные проекты для показа работы комплекса.
package demo

import (
	"embed"
	"io/fs"
	"strings"

	"codeguard/internal/scan"
)

//go:embed testdata
var files embed.FS

type Project struct{ ID, Title, Note string }

var Projects = []Project{
	{"shop-go", "Магазин на Go", "Интернет-магазин с типичными уязвимостями"},
	{"shop-go-fixed", "Магазин на Go, исправленный", "Тот же код после рекомендаций комплекса"},
	{"shop-php", "Магазин на PHP", "Интернет-магазин с типичными уязвимостями"},
	{"shop-php-fixed", "Магазин на PHP, исправленный", "Тот же код после рекомендаций комплекса"},
	{"broken-php", "Файл с ошибкой синтаксиса", "Показывает, что незавершённая проверка не пропускает слияние"},
}

func Files(id string) (scan.Files, bool) {
	for _, p := range Projects {
		if p.ID != id {
			continue
		}
		sub, err := fs.Sub(files, "testdata/"+p.ID)
		if err != nil {
			return nil, false
		}
		out := scan.Files{}
		fs.WalkDir(sub, ".", func(n string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				// Go не вшивает каталоги с go.mod, поэтому файл хранится как go.mod.txt
				out[strings.TrimSuffix(n, ".txt")], _ = fs.ReadFile(sub, n)
			}
			return nil
		})
		return out, true
	}
	return nil, false
}
